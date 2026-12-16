"""
HSC Demo Launcher
=================
One-click script to start the Hybrid Security Center.
Edit PROTECTED_FOLDER and PCAP_PATH below for your environment.
"""

import os
import sys

# Ensure we can import app package
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Print intro without unicode chars to avoid encoding issues
print("=" * 60)
print("HYBRID SECURITY CENTER - DEMO LAUNCHER")
print("Intro to Cybersecurity Final Project")
print("=" * 60)

from app.security_center import main

if __name__ == "__main__":
    main()
