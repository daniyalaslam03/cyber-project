"""
Infostealer Detector - Honeytoken Credential Guard
==================================================
F3: instead of watching real browser cookie stores (which the browser
itself reads - without process-level tracking the old model could never
distinguish a legitimate Chrome read from an infostealer's, and the
allowed-process list was therefore unenforceable), this detector uses a
HONEYTOKEN model:

  * At startup it plants a decoy credential file
    (``passwords_honeytoken.txt``, content FAKE-CREDENTIALS-DO-NOT-USE)
    inside the protected folder it watches. An attacker who exfiltrates
    it gains only worthless fake data.
  * Any filesystem event on a honeytoken file is, by definition,
    credential-theft behaviour: nothing legitimate ever touches a decoy
    credential file. That gives a high-confidence signal with zero
    browser false positives.

Matching is EXACT: the event path is normalised with
``os.path.normcase(os.path.realpath(path))`` and compared against the
known honeytoken set - no substring matching, so an unrelated file that
merely looks similar can never trigger the alert.

Honest scope: the detector emits a CRITICAL alert; it does not block or
kill anything, and it does no process-level attribution (a psutil-based
implementation would be a future extension).

What counts as "access": modify, create, delete and rename events on every
platform, plus *reads* where the OS file watcher reports them (Linux
inotify "opened" events). Windows file watchers do not report reads, so a
read-only theft there is NOT detected.
"""

import os
import time
from datetime import datetime

# F3: the decoy credential content. Deliberately fake: an attacker who
# "steals" it gains nothing usable, and it is safe to ship in the repo.
HONEYTOKEN_CONTENT = "FAKE-CREDENTIALS-DO-NOT-USE"
DEFAULT_HONEYTOKEN_NAME = "passwords_honeytoken.txt"


class InfostealerDetector:
    def __init__(self, alert_callback, protected_folder=None):
        self.alert_callback = alert_callback
        self.protected_folder = protected_folder
        self.honeytoken_name = DEFAULT_HONEYTOKEN_NAME
        # F3: the decoy files we planted ourselves, stored as normalized
        # path keys (exact match - never substrings).
        self.honeytokens = set()
        # Per-file time of the last alert, used only to collapse the burst
        # of open/close events one read produces (see check_access).
        self._last_alert = {}
        if protected_folder:
            self._seed_honeytoken()

    def _norm(self, path):
        """Exact path identity: case-insensitive and fully resolved."""
        return os.path.normcase(os.path.realpath(path))

    def _seed_honeytoken(self):
        """Plant the decoy credential file in the protected folder.

        Ordering requirement: this runs in the handler constructor, which
        happens BEFORE the watchdog observer starts (see start_guardian in
        monitor.py), so the seeding write is never observed as an event.
        An already-existing honeytoken (previous run) is left in place -
        no write, no event.
        """
        path = os.path.join(self.protected_folder, self.honeytoken_name)
        if not os.path.exists(path):
            try:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(HONEYTOKEN_CONTENT + "\n")
            except OSError as e:
                print(f"[!] Could not seed honeytoken {path}: {e}")
        self.honeytokens.add(self._norm(path))

    def check_access(self, file_path, dedupe=False):
        """Called on every file event in the protected folder.

        Fires the alert ONLY when the event touches one of our honeytoken
        files - a decoy credential file. Nothing legitimate ever reads or
        modifies a honeytoken, so the match is a definitive signal.
        """
        key = self._norm(file_path)
        if key not in self.honeytokens:
            return
        if dedupe:
            now = time.monotonic()
            if now - self._last_alert.get(key, float("-inf")) < 2.0:
                return
            self._last_alert[key] = now
        self._emit_infostealer_alert(file_path, key)

    def _emit_infostealer_alert(self, file_path, target):
        alert = {
            "type": "INFOSTEALER",
            "severity": "CRITICAL",
            "src_ip": "localhost",
            "dst_ip": "localhost",
            "file": file_path,
            "target": target,
            "reason": "honeytoken_access",
            "confidence": 0.99,
            "timestamp": datetime.now().strftime("%H:%M:%S"),
        }
        self.alert_callback(alert)
        # F3: honest wording - the detector detects and alerts; it does
        # not actually block the access.
        print(f"[!] INFOSTEALER ALERT: honeytoken accessed at {target}")
