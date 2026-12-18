"""
Ransomware Engine - Heuristic Detection + Restore-from-Backup
=============================================================
Monitors file-change frequency and extension changes in a protected
folder. When ransomware-like behaviour is detected (many DISTINCT files
changed inside a short window, or a suspicious extension such as
".encrypted" appears):

  * a CRITICAL alert is pushed to the dashboard via alert_callback,
  * the affected file is restored from the backup copy under BACKUP_ROOT.

Auto-response scope (be honest about it):
  * Backup/restore: implemented. _make_backup() keeps a first-known-good
    copy before a file can be modified; restore_file() copies it back.
  * Process kill: NOT implemented. _guess_offending_pid() is a placeholder
    that always returns None, so _kill_process() is never actually called
    and no process is ever terminated by this engine. The subprocess code
    is kept only for a future psutil-based implementation.

F2 hardening:
  * change_log now counts DISTINCT files per window. The old raw event
    count false-positived on one process writing a single file 6 times.
  * restore_file() marks the file as restored so the observer's event for
    our own restore write does not re-trip the heuristics - no alert
    feedback loop.
  * A cooldown after each alert prevents one incident from spamming a new
    alert on every subsequent write. Backups still happen during cooldown.
"""

import os
import time
import shutil
import subprocess
import platform
from collections import deque
from datetime import datetime

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RUNTIME_DIR = os.path.abspath(os.environ.get("HSC_RUNTIME_DIR", os.path.join(PROJECT_ROOT, "runtime")))
BACKUP_ROOT = os.path.join(RUNTIME_DIR, "backups")
MAX_FILES_PER_WINDOW = 5       # >=5 DISTINCT files in the window = suspicious
TIME_WINDOW_SECONDS = 10       # sliding window
RESTORE_SUPPRESSION_SECONDS = 30  # F2: ignore events on a file we just restored
ALERT_COOLDOWN_SECONDS = 60   # F2: no repeat alert for 60 s after one fires


class RansomwareEngine:
    def __init__(self, protected_folder, alert_callback):
        self.protected_folder = protected_folder
        self.alert_callback = alert_callback
        # F2: (timestamp, normalized-file) pairs, not raw timestamps, so
        # the rapid-changes heuristic can count DISTINCT files.
        self.change_log = deque(maxlen=1000)
        self.suspicious_extensions = {".encrypted", ".locked", ".crypt", ".ransom", ".wcry"}
        # F2: {normalized-file: timestamp} - files we ourselves just
        # restored; their follow-up observer events are our own writes.
        self._restored_at = {}
        # F2: time of the last alert (0 = never) drives the cooldown.
        self._last_alert_at = 0.0
        os.makedirs(BACKUP_ROOT, exist_ok=True)
        self._seed_backups()

    def _norm(self, file_path):
        """F2/F3: stable, case-insensitive identity for a file path.

        Windows paths are case-insensitive; normcase + realpath gives one
        key for the same file no matter how it was spelled.
        """
        return os.path.normcase(os.path.realpath(file_path))

    def _backup_path(self, file_path):
        """Return a backup path only when the file is inside the watched tree."""
        source = os.path.realpath(file_path)
        root = os.path.realpath(self.protected_folder)
        try:
            if os.path.commonpath([source, root]) != root:
                return None
        except ValueError:
            return None
        relative = os.path.relpath(source, root)
        if relative == os.pardir or relative.startswith(os.pardir + os.sep):
            return None
        return os.path.join(BACKUP_ROOT, relative)

    def _seed_backups(self):
        """Keep a first-known-good copy before watching subsequent changes."""
        for current_root, _, filenames in os.walk(self.protected_folder):
            for filename in filenames:
                source = os.path.join(current_root, filename)
                self._make_backup(source)

    def _make_backup(self, file_path):
        """Copy a file to the hidden backup folder before it gets encrypted."""
        try:
            backup_path = self._backup_path(file_path)
            if backup_path and os.path.isfile(file_path) and not os.path.exists(backup_path):
                os.makedirs(os.path.dirname(backup_path), exist_ok=True)
                shutil.copy2(file_path, backup_path)
        except Exception as e:
            print(f"[!] Backup failed for {file_path}: {e}")

    def restore_file(self, file_path):
        """Restore a file from backup and mark it as restored (F2).

        The restore write itself lands inside the watched folder, so the
        observer reports it back as a normal filesystem event. Without the
        mark below, check_file_event() would see the same suspicious
        extension again and re-fire the alert - an alert feedback loop.
        Restored files are therefore exempt from the heuristics for
        RESTORE_SUPPRESSION_SECONDS.
        """
        backup_path = self._backup_path(file_path)
        if backup_path and os.path.isfile(backup_path):
            os.makedirs(os.path.dirname(os.path.abspath(file_path)), exist_ok=True)
            shutil.copy2(backup_path, file_path)
            self._restored_at[self._norm(file_path)] = time.time()
            # Prune stale entries so the dict cannot grow without bound
            # over a long run.
            cutoff = time.time() - RESTORE_SUPPRESSION_SECONDS
            self._restored_at = {k: t for k, t in self._restored_at.items() if t > cutoff}
            print(f"[+] Restored: {file_path}")
            return True
        return False

    def _kill_process(self, pid):
        """Terminate a process by PID (cross-platform).

        Currently DEAD CODE: _guess_offending_pid() is a placeholder that
        always returns None, so this is never reached. Kept for a future
        psutil-based implementation - see the module docstring.
        """
        try:
            system = platform.system()
            if system == "Windows":
                subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True)
            else:
                os.kill(pid, 9)
            print(f"[+] Killed process PID {pid}")
        except Exception as e:
            print(f"[!] Could not kill PID {pid}: {e}")

    def check_file_event(self, file_path, action, dest_path=None):
        """Called on every file modify/create/delete/move in protected folder.

        For ``action == "moved"`` ``file_path`` is the ORIGINAL name (it is
        what we hold a backup of and what gets restored) and ``dest_path``
        is the new name, which is where a ransomware extension shows up.
        """
        now = time.time()
        key = self._norm(file_path)

        # F2: our own restore writes must not re-trip the heuristics. If
        # this file was just restored, the event is (almost certainly) the
        # restore write landing in the watched folder - skip it entirely:
        # no change_log entry, no backup, no alert.
        restored_at = self._restored_at.get(key)
        if restored_at is not None and now - restored_at <= RESTORE_SUPPRESSION_SECONDS:
            return

        # F2: record (timestamp, file) so the rapid-changes heuristic can
        # count DISTINCT files instead of raw events.
        self.change_log.append((now, key))

        # Remove old entries outside the time window
        while self.change_log and now - self.change_log[0][0] > TIME_WINDOW_SECONDS:
            self.change_log.popleft()

        # Backup any modified file immediately (so we can restore later)
        if action in ("modified", "created"):
            self._make_backup(file_path)

        # F2 cooldown: after an alert, a short quiet period stops the same
        # incident from re-alerting on every subsequent write.
        in_cooldown = now - self._last_alert_at <= ALERT_COOLDOWN_SECONDS

        # Heuristic: too many DISTINCT files changed too fast
        distinct_files = {p for (t, p) in self.change_log}
        if not in_cooldown and len(distinct_files) >= MAX_FILES_PER_WINDOW:
            self._trigger_ransomware_alert(file_path)

        # Heuristic: suspicious extension (on a rename, look at the new name)
        _, ext = os.path.splitext(dest_path or file_path)
        if not in_cooldown and ext.lower() in self.suspicious_extensions:
            self._trigger_ransomware_alert(file_path, reason="suspicious_extension")

    def _trigger_ransomware_alert(self, file_path, reason="rapid_file_changes"):
        """Emit alert and attempt auto-response."""
        pid = self._guess_offending_pid()  # placeholder; real impl uses psutil
        alert = {
            "type": "RANSOMWARE",
            "severity": "CRITICAL",
            "src_ip": "localhost",
            "dst_ip": "localhost",
            "file": file_path,
            "reason": reason,
            "confidence": 0.90,
            "timestamp": datetime.now().strftime("%H:%M:%S"),
        }
        self.alert_callback(alert)
        # F2: record the alert time; the heuristics stay quiet for
        # ALERT_COOLDOWN_SECONDS afterwards.
        self._last_alert_at = time.time()

        # Attempt to kill the likely culprit process
        if pid:
            self._kill_process(pid)

        # Restore affected file (marks the file as restored - F2)
        self.restore_file(file_path)

    def _guess_offending_pid(self):
        """Tries to identify which process is writing files.
        For a robust version, integrate psutil to map file handles to PIDs.
        """
        # Simple placeholder: return None so we don't kill random processes
        # In production, use psutil.Process().open_files() to find writer.
        return None
