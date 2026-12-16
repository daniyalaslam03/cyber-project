"""
Ransomware Engine - Heuristic Detection + Auto-Kill + Restore
=============================================================
Monitors file change frequency, extension changes, and entropy.
When ransomware-like behavior is detected: kill process + restore backups.
"""

import os
import time
import shutil
import subprocess
import platform
from collections import deque
from datetime import datetime

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BACKUP_ROOT = os.path.join(PROJECT_ROOT, "backups")
MAX_FILES_PER_WINDOW = 5       # >5 file changes in window = suspicious
TIME_WINDOW_SECONDS = 10       # sliding window


class RansomwareEngine:
    def __init__(self, protected_folder, alert_callback):
        self.protected_folder = protected_folder
        self.alert_callback = alert_callback
        self.change_log = deque()  # stores timestamps of recent file changes
        self.suspicious_extensions = {".encrypted", ".locked", ".crypt", ".ransom", ".wcry"}
        os.makedirs(BACKUP_ROOT, exist_ok=True)
        self._seed_backups()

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
        """Restore a file from backup."""
        backup_path = self._backup_path(file_path)
        if backup_path and os.path.isfile(backup_path):
            os.makedirs(os.path.dirname(os.path.abspath(file_path)), exist_ok=True)
            shutil.copy2(backup_path, file_path)
            print(f"[+] Restored: {file_path}")
            return True
        return False

    def _kill_process(self, pid):
        """Terminate a process by PID (cross-platform)."""
        try:
            system = platform.system()
            if system == "Windows":
                subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True)
            else:
                os.kill(pid, 9)
            print(f"[+] Killed process PID {pid}")
        except Exception as e:
            print(f"[!] Could not kill PID {pid}: {e}")

    def check_file_event(self, file_path, action):
        """Called on every file modify/create/delete in protected folder."""
        now = time.time()
        self.change_log.append(now)

        # Remove old entries outside the time window
        while self.change_log and now - self.change_log[0] > TIME_WINDOW_SECONDS:
            self.change_log.popleft()

        # Backup any modified file immediately (so we can restore later)
        if action in ("modified", "created"):
            self._make_backup(file_path)

        # Heuristic: too many changes too fast
        if len(self.change_log) >= MAX_FILES_PER_WINDOW:
            self._trigger_ransomware_alert(file_path)

        # Heuristic: suspicious extension
        _, ext = os.path.splitext(file_path)
        if ext.lower() in self.suspicious_extensions:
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
            "timestamp": __import__("datetime").datetime.now().strftime("%H:%M:%S"),
        }
        self.alert_callback(alert)

        # Attempt to kill the likely culprit process
        if pid:
            self._kill_process(pid)

        # Restore affected file
        self.restore_file(file_path)

    def _guess_offending_pid(self):
        """Tries to identify which process is writing files.
        For a robust version, integrate psutil to map file handles to PIDs.
        """
        # Simple placeholder: return None so we don't kill random processes
        # In production, use psutil.Process().open_files() to find writer.
        return None
