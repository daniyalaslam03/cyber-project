"""Task 6.3: file-monitor tests using tempfile.TemporaryDirectory().

Exercises the REAL GuardianEventHandler (watchdog handler) plus
RansomwareEngine and InfostealerDetector without touching the project's
protected directories:

  - All watched folders are temp dirs (pytest tmp_path / TemporaryDirectory).
  - RansomwareEngine.BACKUP_ROOT is monkeypatched to a temp dir so backup
    copies never land in the project's backups/ folder.
  - Watchdog event objects are simple namespaces (the handler only reads
    .src_path / .is_directory), plus one test that drives a real
    watchdog Observer against a temp folder.

No network traffic is involved.

Run with: python -m pytest tests/test_guardian_file_monitor.py -v
"""
from __future__ import annotations

import os
import sys
import time
from types import SimpleNamespace

import pytest

# Ensure the project root is on sys.path so the `app` package is importable.
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app.guardian import monitor as monitor_module  # noqa: E402
from app.guardian import ransomware_engine as re_module  # noqa: E402
from watchdog.observers import Observer  # noqa: E402


def _event(path, is_directory=False):
    """A minimal stand-in for a watchdog FileSystemEvent."""
    return SimpleNamespace(src_path=path, is_directory=is_directory, is_symlink=False)


@pytest.fixture()
def env(tmp_path, monkeypatch):
    """Handler wired to a temp protected folder with a temp backup root."""
    protected = tmp_path / "protected"
    protected.mkdir()
    backup_root = tmp_path / "backup_root"
    alerts = []
    monkeypatch.setattr(re_module, "BACKUP_ROOT", str(backup_root))
    handler = monitor_module.GuardianEventHandler(alerts.append, str(protected))
    return SimpleNamespace(
        protected=protected,
        backup_root=backup_root,
        alerts=alerts,
        handler=handler,
    )


class TestRansomwareHeuristics:
    def test_rapid_file_changes_trigger_alert(self, env):
        # Five file changes inside the 10s window (>= MAX_FILES_PER_WINDOW=5)
        # trips the rapid-changes heuristic on the fifth event.
        paths = []
        for i in range(5):
            path = env.protected / f"doc_{i}.txt"
            path.write_text(f"content {i}\n")
            paths.append(str(path))
        for path in paths:
            env.handler.on_modified(_event(path))

        ransomware = [a for a in env.alerts if a["type"] == "RANSOMWARE"]
        assert len(ransomware) == 1
        assert ransomware[0]["severity"] == "CRITICAL"
        assert ransomware[0]["reason"] == "rapid_file_changes"
        # Backup copies were written under the monkeypatched temp root only.
        assert (env.backup_root / "doc_0.txt").is_file()
        assert (env.backup_root / "doc_4.txt").is_file()
        # Nothing leaked into the project backups/ folder.
        project_backups = os.path.join(PROJECT_ROOT, "backups")
        for leaked in ("doc_0.txt", "doc_4.txt"):
            assert not os.path.exists(os.path.join(project_backups, leaked))

    def test_quiet_activity_no_alert(self, env):
        # 4 changes (< 5) with benign extensions: no alert.
        for i in range(4):
            path = env.protected / f"note_{i}.md"
            path.write_text("x\n")
            env.handler.on_modified(_event(str(path)))
        assert [a for a in env.alerts if a["type"] == "RANSOMWARE"] == []

    def test_suspicious_extension_triggers_single_alert(self, env):
        path = env.protected / "secret.txt.encrypted"
        path.write_text("x")
        env.handler.on_created(_event(str(path)))

        ransomware = [a for a in env.alerts if a["type"] == "RANSOMWARE"]
        assert len(ransomware) == 1
        assert ransomware[0]["reason"] == "suspicious_extension"

    def test_directory_events_are_ignored(self, env):
        sub = env.protected / "subdir"
        sub.mkdir()
        for _ in range(6):
            env.handler.on_created(_event(str(sub), is_directory=True))
        assert env.alerts == [], "directory events must be ignored by the handler"


class TestInfostealerDetector:
    def test_credential_store_access_flagged(self, env, tmp_path, monkeypatch):
        # Point the detector's sensitive-path list at a temp credential dir
        # (the real browser paths live outside any test fixture we control).
        cred_dir = tmp_path / "cred"
        cred_dir.mkdir()
        cookie_file = cred_dir / "Cookies"
        cookie_file.write_text("")
        env.handler.infostealer.sensitive_paths = [str(cred_dir)]

        env.handler.on_created(_event(str(cookie_file)))

        info = [a for a in env.alerts if a["type"] == "INFOSTEALER"]
        assert len(info) == 1
        assert info[0]["severity"] == "CRITICAL"
        assert info[0]["target"] == str(cred_dir)

    def test_unrelated_file_no_infostealer_alert(self, env, tmp_path, monkeypatch):
        cred_dir = tmp_path / "cred"
        cred_dir.mkdir()
        env.handler.infostealer.sensitive_paths = [str(cred_dir)]
        benign = env.protected / "readme.txt"
        benign.write_text("hello\n")

        env.handler.on_modified(_event(str(benign)))
        assert [a for a in env.alerts if a["type"] == "INFOSTEALER"] == []


class TestRealObserver:
    def test_watchdog_observer_sees_real_filesystem_event(self, tmp_path, monkeypatch):
        """Drive a real watchdog Observer against a temp folder.

        One file with a suspicious extension is enough to trip the
        suspicious-extension heuristic (no 5-file rapid-change timing
        dependency), which keeps the test fast and deterministic.
        """
        watched = tmp_path / "watched"
        watched.mkdir()
        backup_root = tmp_path / "bk"
        monkeypatch.setattr(re_module, "BACKUP_ROOT", str(backup_root))

        alerts = []
        handler = monitor_module.GuardianEventHandler(alerts.append, str(watched))
        observer = Observer()
        observer.schedule(handler, str(watched), recursive=True)
        observer.start()
        try:
            target = watched / "ransom_probe.encrypted"
            target.write_text("probe")
            deadline = time.time() + 8
            while time.time() < deadline:
                if any(a["type"] == "RANSOMWARE" for a in alerts):
                    break
                time.sleep(0.1)
        finally:
            observer.stop()
            observer.join()

        ransomware = [a for a in alerts if a["type"] == "RANSOMWARE"]
        assert len(ransomware) >= 1, "restore re-triggers the event on the .encrypted file"
        assert all(a["reason"] == "suspicious_extension" for a in ransomware)
        assert os.path.basename(ransomware[0]["file"]) == "ransom_probe.encrypted"
