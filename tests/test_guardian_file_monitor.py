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

F2 hardening coverage (ransomware_engine):
  - restore suppression: the observer event for the engine's own restore
    write is ignored (no alert feedback loop),
  - distinct-file counting: repeated writes to one file do not trip the
    rapid-changes heuristic,
  - alert cooldown: a second suspicious file written right after an alert
    does not spam a second alert.

F3 coverage (infostealer_detector, honeytoken model):
  - the decoy credential file is seeded into the protected folder,
  - touching the honeytoken fires an INFOSTEALER alert,
  - lookalike paths outside the folder and benign files never alert.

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
        tmp=tmp_path,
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


class TestRansomwareF2Hardening:
    """F2 fixes in ransomware_engine, driven through the real handler."""

    def test_repeat_writes_to_single_file_do_not_alert(self, env):
        # Six writes to ONE file. The old raw event count (6 >= 5) would
        # have false-positived; the F2 distinct-file count sees 1 file.
        path = env.protected / "one.txt"
        for i in range(6):
            path.write_text(f"revision {i}\n")
            env.handler.on_modified(_event(str(path)))
        assert [a for a in env.alerts if a["type"] == "RANSOMWARE"] == []

    def test_restore_write_does_not_refire_alert(self, env):
        # Deterministic simulation of the real-observer feedback loop:
        # the engine's own restore write lands back in the watched folder
        # and must be ignored instead of re-tripping the heuristics.
        path = env.protected / "victim.txt.encrypted"
        path.write_text("encrypted")
        env.handler.on_created(_event(str(path)))
        assert len([a for a in env.alerts if a["type"] == "RANSOMWARE"]) == 1

        # The observer's event for the restore write: same file, "modified".
        env.handler.ransomware.check_file_event(str(path), "modified")
        assert len([a for a in env.alerts if a["type"] == "RANSOMWARE"]) == 1, \
            "restore write re-fired the heuristics (feedback loop)"

    def test_cooldown_suppresses_repeat_alerts(self, env):
        # First suspicious-extension event fires the alert; a second
        # suspicious file written within the cooldown window must not
        # spam a second alert - but its backup copy is still made.
        first = env.protected / "a.txt.encrypted"
        first.write_text("x")
        env.handler.on_created(_event(str(first)))
        second = env.protected / "b.txt.encrypted"
        second.write_text("y")
        env.handler.on_created(_event(str(second)))

        ransomware = [a for a in env.alerts if a["type"] == "RANSOMWARE"]
        assert len(ransomware) == 1, "cooldown must suppress the second alert"
        # Backups are NOT suppressed during the cooldown.
        assert (env.backup_root / "a.txt.encrypted").is_file()
        assert (env.backup_root / "b.txt.encrypted").is_file()

    def test_cooldown_lifts_after_window(self, env, monkeypatch):
        # With the cooldown window shrunk to 0 seconds, the second
        # suspicious file alerts again - proving the suppression is the
        # cooldown itself, not a permanent latch.
        monkeypatch.setattr(re_module, "ALERT_COOLDOWN_SECONDS", 0)
        first = env.protected / "c.txt.encrypted"
        first.write_text("x")
        env.handler.on_created(_event(str(first)))
        second = env.protected / "d.txt.encrypted"
        second.write_text("y")
        env.handler.on_created(_event(str(second)))
        assert len([a for a in env.alerts if a["type"] == "RANSOMWARE"]) == 2


class TestInfostealerDetector:
    """F3 honeytoken model: touching the decoy credential file is a
    definitive infostealer signal; unrelated files (even lookalike paths)
    must never alert."""

    def test_honeytoken_seeded_into_protected_folder(self, env):
        # The detector plants its decoy file at construction (before the
        # observer starts) so an attacker who reads it gets fake data.
        honeytoken = env.protected / "passwords_honeytoken.txt"
        assert honeytoken.is_file(), "detector must seed the honeytoken file"
        assert "FAKE-CREDENTIALS-DO-NOT-USE" in honeytoken.read_text()

    def test_honeytoken_access_flagged(self, env):
        honeytoken = env.protected / "passwords_honeytoken.txt"
        env.handler.on_modified(_event(str(honeytoken)))

        info = [a for a in env.alerts if a["type"] == "INFOSTEALER"]
        assert len(info) == 1
        assert info[0]["severity"] == "CRITICAL"
        assert info[0]["reason"] == "honeytoken_access"
        # Exact match against the seeded path key (normalized, no
        # substring), not a real browser credential path.
        assert "passwords_honeytoken.txt" in info[0]["target"]

    def test_lookalike_path_outside_folder_no_alert(self, env):
        # F3 regression: the old substring matcher flagged any path that
        # merely contained a sensitive substring. A same-named file that
        # lives OUTSIDE the protected folder must not alert.
        lookalike_dir = env.tmp / "elsewhere"
        lookalike_dir.mkdir()
        decoy = lookalike_dir / "passwords_honeytoken.txt"
        decoy.write_text("x")
        env.handler.on_modified(_event(str(decoy)))
        assert [a for a in env.alerts if a["type"] == "INFOSTEALER"] == []

    def test_unrelated_file_no_infostealer_alert(self, env):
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
        F2: the restore write that follows the alert is suppressed, so the
        test asserts exactly one alert.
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
        # F2: the engine's own restore write lands back in the watched
        # folder and must NOT re-trip the heuristics - exactly one alert
        # per incident, not a feedback loop of repeated alerts.
        assert len(ransomware) == 1, "restore write must be suppressed (no alert feedback loop)"
        assert all(a["reason"] == "suspicious_extension" for a in ransomware)
        assert os.path.basename(ransomware[0]["file"]) == "ransom_probe.encrypted"
