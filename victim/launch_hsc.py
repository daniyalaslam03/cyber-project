"""
HSC Victim Launcher - Hybrid Security Center for VM Lab Victim Machine (Windows)

Runs the HSC dashboard in LIVE network sniffing mode so it detects real attack
traffic coming from the attacker Kali VM over the shared VM network.

Usage on victim Windows VM:
    python launch_hsc.py
    
Or build as standalone EXE (no Python install needed on victim):
    build_exe.bat
"""

import os
import sys
import socket
import threading

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("HSC_RUNTIME_DIR", os.path.join(PROJECT_ROOT, "runtime"))
os.makedirs(os.environ["HSC_RUNTIME_DIR"], exist_ok=True)
sys.path.insert(0, PROJECT_ROOT)

# Silence scapy libpcap warnings on Windows before importing scapy
import logging
logging.getLogger("scapy").setLevel(logging.ERROR)

from app.security_center import HybridSecurityCenter


def get_local_ip():
    """Return the VM's LAN IP address (used to tell the attacker what to target)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # Doesn't actually connect; just forces the OS to pick an interface
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
    except Exception:
        ip = "127.0.0.1"
    finally:
        s.close()
    return ip


def pick_interface():
    """Let the operator pick which VM NIC to sniff on."""
    try:
        from scapy.all import get_if_list, get_if_addr
        ifaces = get_if_list()
        print("\n[+] Available network interfaces on this victim VM:")
        for i, iface in enumerate(ifaces):
            try:
                addr = get_if_addr(iface)
            except Exception:
                addr = "0.0.0.0"
            print(f"    [{i}] {iface}  ({addr})")
        choice = input("\n[?] Enter interface number to sniff (or press Enter for auto): ").strip()
        if choice.isdigit() and 0 <= int(choice) < len(ifaces):
            return ifaces[int(choice)]
    except Exception as e:
        print(f"[!] Could not list interfaces: {e}")
    return None  # auto


def main():
    print("=" * 60)
    print("HYBRID SECURITY CENTER - VICTIM VM (LIVE SNIFF MODE)")
    print("=" * 60)

    local_ip = get_local_ip()
    print(f"\n[+] This victim VM IP: {local_ip}")
    print("[+] Tell your attacker Kali VM to target: " + local_ip)

    iface = pick_interface()

    PROTECTED_FOLDER = os.path.join(os.environ["HSC_RUNTIME_DIR"], "protected")
    os.makedirs(PROTECTED_FOLDER, exist_ok=True)

    hsc = HybridSecurityCenter(
        protected_folder=PROTECTED_FOLDER,
        capture_iface=iface if iface else "Wi-Fi",
        pcap_replay=False,          # LIVE sniffing - detects real attacker traffic
        pcap_path=None,
    )

    print("\n[*] Starting Hybrid Security Center (live sniffing)...")
    print("[*] Dashboard will be at: http://<this-vm-ip>:5000")
    print("[*] Guardian is watching:", PROTECTED_FOLDER)
    print("[*] Press Ctrl+C to stop.\n")

    try:
        hsc.start()
    except KeyboardInterrupt:
        hsc.stop()
        print("\n[!] HSC Victim stopped.")


if __name__ == "__main__":
    main()
