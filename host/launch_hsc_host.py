"""Launch HSC on the Windows host and capture only the VirtualBox Host-only NIC.

Run from an elevated PowerShell/CMD after installing requirements and Npcap.
The dashboard remains bound to 127.0.0.1 and is not exposed to Kali.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)


def list_ipv4_interfaces():
    try:
        from scapy.all import get_if_list, get_if_addr
    except Exception as exc:
        raise RuntimeError("Scapy is unavailable. Install requirements.txt first.") from exc
    found = []
    for name in get_if_list():
        try:
            addr = get_if_addr(name)
        except Exception:
            continue
        if addr and addr != "0.0.0.0":
            found.append((name, addr))
    return found


def main():
    print("=" * 68)
    print("HYBRID SECURITY CENTER - WINDOWS HOST / VIRTUALBOX HOST-ONLY LAB")
    print("=" * 68)
    print("Dashboard: http://127.0.0.1:5000 (local Windows browser only)")
    print("PCAP replay: disabled; live capture only")

    interfaces = list_ipv4_interfaces()
    if not interfaces:
        raise SystemExit("No IPv4 interfaces found. Check Npcap and network adapters.")

    print("\nAvailable IPv4 interfaces:")
    for idx, (name, addr) in enumerate(interfaces):
        marker = "  <-- VirtualBox Host-only subnet" if addr.startswith("192.168.56.") else ""
        print(f"  [{idx}] {name}  {addr}{marker}")

    while True:
        choice = input("\nSelect the interface whose IP is your VirtualBox Host-only IP: ").strip()
        if choice.isdigit() and int(choice) < len(interfaces):
            iface, host_ip = interfaces[int(choice)]
            break
        print("Invalid selection. Enter one of the listed numbers.")

    if host_ip.startswith("127."):
        raise SystemExit("Loopback selected. Choose the VirtualBox Host-only adapter instead.")
    if not ("virtualbox" in iface.lower() or "host-only" in iface.lower() or host_ip.startswith("192.168.56.")):
        print("WARNING: the selected adapter does not look like a standard VirtualBox Host-only adapter.")
        confirm = input("Continue only if this is your isolated Host-only adapter [y/N]? ").strip().lower()
        if confirm != "y":
            raise SystemExit("Select the correct VirtualBox Host-only adapter and try again.")

    runtime = ROOT / "runtime"
    protected = runtime / "protected"
    protected.mkdir(parents=True, exist_ok=True)
    runtime.mkdir(exist_ok=True)
    os.environ["HSC_RUNTIME_DIR"] = str(runtime)

    os.environ["HSC_PCAP_REPLAY"] = "0"
    os.environ["HSC_HOME_IP"] = host_ip
    os.environ["HSC_CAPTURE_IFACE"] = iface
    os.environ["HSC_HOST"] = "127.0.0.1"
    os.environ["HSC_PORT"] = "5000"
    os.environ["HSC_PROTECTED_FOLDER"] = str(protected)

    print(f"\nSelected interface: {iface}")
    print(f"Host-only IP:       {host_ip}")
    print(f"Protected folder:   {protected}")
    print(f"Runtime data:       {runtime}")
    print("\nStart HSC. Press Ctrl+C to stop.\n")

    from app.security_center import HybridSecurityCenter
    hsc = HybridSecurityCenter(
        protected_folder=str(protected),
        capture_iface=iface,
        pcap_replay=False,
        pcap_path=None,
    )
    try:
        hsc.start()
    except KeyboardInterrupt:
        print("\nStopping HSC...")
    finally:
        hsc.stop()
        print("HSC stopped.")


if __name__ == "__main__":
    main()
