"""
HSC Demo Launcher
=================
One-click script to start the Hybrid Security Center.
Edit PROTECTED_FOLDER and PCAP_PATH below for your environment.
"""

import os
import sys

# Ensure generated databases, captures and reports stay out of source folders.
PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
os.environ.setdefault("HSC_RUNTIME_DIR", os.path.join(PROJECT_ROOT, "runtime"))
os.makedirs(os.environ["HSC_RUNTIME_DIR"], exist_ok=True)

# Ensure we can import app package
sys.path.insert(0, PROJECT_ROOT)

# Print intro without unicode chars to avoid encoding issues
print("=" * 60)
print("HYBRID SECURITY CENTER - DEMO LAUNCHER")
print("Intro to Cybersecurity Final Project")
print("=" * 60)

from app.security_center import main

if __name__ == "__main__":
    main()
