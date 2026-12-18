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
        # F3: the infostealer detector gets the protected folder so it can
        # plant its honeytoken decoy file BEFORE the observer starts (the
        # seeding write must not be observed as an event).
        self.infostealer = InfostealerDetector(alert_callback, protected_folder)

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

    def on_moved(self, event):
        """Renames: ransomware typically renames files (x.docx -> x.docx.locked).

        Without this handler a pure rename produced no alert at all.
        """
        if event.is_directory:
            return
        self._check_event(event.src_path, "moved", dest_path=event.dest_path)

    def on_opened(self, event):
        """File opened (reported by Linux/inotify only).

        Only the honeytoken cares about opens: reading a decoy credential
        file is exactly what an infostealer does. On Windows the watcher
        cannot see reads, so this handler is simply never called there.
        """
        if event.is_directory:
            return
        self.infostealer.check_access(event.src_path, dedupe=True)

    def _check_event(self, file_path, action, dest_path=None):
        # 1. Ransomware heuristic
        self.ransomware.check_file_event(file_path, action, dest_path=dest_path)

        # 2. Infostealer credential access (a renamed honeytoken counts too)
        self.infostealer.check_access(file_path)
        if dest_path:
            self.infostealer.check_access(dest_path)


# F8: registry of live watchdog observers. start_guardian() used to leave
# the observer running forever (only a bare KeyboardInterrupt stopped it),
# so the orchestrator's stop() path could never clean up the guardian.
_active_observers = []
_active_observers_lock = threading.Lock()
_running = True  # F8: flipped to False by stop_guardian() to end the loop


def is_guardian_running():
    """True while at least one watchdog observer started by us is alive."""
    with _active_observers_lock:
        return any(observer.is_alive() for observer in _active_observers)


def stop_guardian():
    """F8: stop and join every observer started by start_guardian().

    Also flips the module flag so the start_guardian() loop exits on its
    own instead of spinning forever in a daemon thread. Safe to call
    multiple times; the registry is cleared on the first call so a second
    call is a no-op instead of a double-join.
    """
    global _running
    _running = False
    with _active_observers_lock:
        observers = list(_active_observers)
        _active_observers.clear()
    for observer in observers:
        observer.stop()
    for observer in observers:
        observer.join(timeout=5)


def start_guardian(protected_folder=None, alert_callback=None):
    """Start the background Guardian observer."""
    if not protected_folder:
        project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        runtime_dir = os.environ.get("HSC_RUNTIME_DIR", os.path.join(project_root, "runtime"))
        protected_folder = os.path.join(runtime_dir, "protected")
    os.makedirs(protected_folder, exist_ok=True)

    # The handler constructor seeds the infostealer honeytoken BEFORE the
    # observer is scheduled, so the seeding write is never reported as an
    # event (F3).
    handler = GuardianEventHandler(alert_callback, protected_folder)
    observer = Observer()
    observer.schedule(handler, protected_folder, recursive=True)
    observer.start()

    # F8: register so stop_guardian() can stop+join it later.
    with _active_observers_lock:
        _active_observers.append(observer)

    print(f"[+] Guardian watching: {protected_folder}")

    global _running
    _running = True  # F8: (re)arm the loop for this start; stop_guardian() clears it
    try:
        while _running:
            time.sleep(1)
    except KeyboardInterrupt:
        stop_guardian()
    observer.join()
