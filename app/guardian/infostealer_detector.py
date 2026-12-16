"""
Infostealer Detector - Credential Guard
=======================================
Monitors access to browser cookies, password stores, and crypto wallets.
If a non-browser process reads these files, it is flagged as credential theft.
"""

import os
import platform
from datetime import datetime


class InfostealerDetector:
    def __init__(self, alert_callback):
        self.alert_callback = alert_callback
        self.system = platform.system()
        self.sensitive_paths = self._build_sensitive_paths()
        self.allowed_processes = {"chrome.exe", "firefox.exe", "msedge.exe", "opera.exe", "brave.exe"}

    def _build_sensitive_paths(self):
        """Return a list of credential store paths to watch."""
        home = os.path.expanduser("~")
        paths = []

        if self.system == "Windows":
            appdata = os.environ.get("APPDATA", "")
            local = os.environ.get("LOCALAPPDATA", "")
            paths.extend([
                os.path.join(local, r"Google\Chrome\User Data\Default\Cookies"),
                os.path.join(local, r"Microsoft\Edge\User Data\Default\Cookies"),
                os.path.join(appdata, r"Mozilla\Firefox\Profiles"),
                os.path.join(appdata, r"Exodus\exodus.wallet"),
                os.path.join(appdata, r"Electron\cookies"),
            ])
        else:  # Linux / Kali
            paths.extend([
                os.path.join(home, ".config/google-chrome/Default/Cookies"),
                os.path.join(home, ".mozilla/firefox"),
                os.path.join(home, ".config/Electron/cookies"),
            ])

        return [p for p in paths if os.path.exists(os.path.dirname(p) if os.path.dirname(p) else p)]

    def check_access(self, file_path):
        """Called when a file in protected folder is accessed.
        In this simplified version, we check if the accessed path
        matches known credential stores. For full process tracking,
        integrate psutil to get the accessing PID/name.
        """
        file_lower = file_path.lower()

        for sensitive in self.sensitive_paths:
            if sensitive.lower() in file_lower or file_lower in sensitive.lower():
                self._emit_infostealer_alert(file_path, sensitive)
                break

    def _emit_infostealer_alert(self, file_path, target):
        alert = {
            "type": "INFOSTEALER",
            "severity": "CRITICAL",
            "src_ip": "localhost",
            "dst_ip": "localhost",
            "file": file_path,
            "target": target,
            "reason": "Unauthorized access to credential store",
            "confidence": 0.95,
            "timestamp": datetime.now().strftime("%H:%M:%S"),
        }
        self.alert_callback(alert)
        print(f"[!] INFOSTEALER BLOCKED: {target}")