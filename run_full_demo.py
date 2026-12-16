#!/usr/bin/env python3
"""Run the network traffic demonstration against an explicitly supplied lab VM.

Host demonstrations should be triggered from the victim dashboard. This script
does not create or modify files on the machine running the attacker toolkit.
"""
import argparse
import sys
import os
import time
import subprocess

parser = argparse.ArgumentParser(description="HSC Full Demo - trigger all attack types")
parser.add_argument("--victim", required=True, help="Victim VM IP (e.g., 192.168.56.101)")
parser.add_argument("--all-lab-attacks", action="store_true",
                    help="also run flood and ARP scenarios; use only on an isolated lab network")
args = parser.parse_args()

VICTIM = args.victim

print("=" * 60)
print("HYBRID SECURITY CENTER DEMO - FULL ATTACK SEQUENCE")
print("=" * 60)
print(f"Victim VM: {VICTIM}")

# 1. Show victim info
print("\n[1] Victim side: check dashboard at http://<victim-ip>:5000")
print(f"    Dashboard URL: http://{VICTIM}:5000")

# 2. Run network traffic via attacker toolkit (if attacker is Kali)
print("\n[2] Running network traffic against the explicitly supplied victim...")
attacker_script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "attacker", "attacker_toolkit.py")
if os.path.exists(attacker_script):
    try:
        result = subprocess.run(
            [sys.executable, attacker_script, "--victim", VICTIM]
            + (["--all"] if args.all_lab_attacks else ["--port-scan", "--beaconing"]),
            timeout=120,
            capture_output=True,
            text=True
        )
        print(result.stdout)
        if result.stderr:
            print(result.stderr)
    except Exception as e:
        print(f"    [!] Attacker failed: {e}")
else:
    print("    [!] attacker_toolkit.py not found, skipping")

print("\n[3] Network traffic sent. Check the HSC dashboard on victim VM.")
print("    Use the dashboard's labeled simulation controls for host alert examples.")
