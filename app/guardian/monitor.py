"""
Guardian Monitor - Host Layer Protection
========================================
Watches a protected folder using watchdog.
Triggers Ransomware Engine and Infostealer Detector on suspicious events.
"""

import os
import threading
import time
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from app.guardian.ransomware_engine import RansomwareEngine
from app.guardian.infostealer_detector import InfostealerDetector


class GuardianEventHandler(FileSystemEventHandler):
    def __init__(self, alert_callback, protected_folder):
        super().__init__()
        self.alert_callback = alert_callback
        self.protected_folder = protected_folder
        self.ransomware = RansomwareEngine(protected_folder, alert_callback)
        self.infostealer = InfostealerDetector(alert_callback)

    def on_modified(self, event):
        if event.is_directory:
            return
        self._check_event(event.src_path, "modified")

    def on_created(self, event):
        if event.is_directory:
            return
        self._check_event(event.src_path, "created")

    def on_deleted(self, event):
        if event.is_directory:
            return
        self._check_event(event.src_path, "deleted")

    def _check_event(self, file_path, action):
        # 1. Ransomware heuristic
        self.ransomware.check_file_event(file_path, action)

        # 2. Infostealer credential access
        self.infostealer.check_access(file_path)


def start_guardian(protected_folder=None, alert_callback=None):
    """Start the background Guardian observer."""
    if not protected_folder:
        project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        protected_folder = os.path.join(project_root, "backups", "protected")
    os.makedirs(protected_folder, exist_ok=True)

    handler = GuardianEventHandler(alert_callback, protected_folder)
    observer = Observer()
    observer.schedule(handler, protected_folder, recursive=True)
    observer.start()

    print(f"[+] Guardian watching: {protected_folder}")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()
