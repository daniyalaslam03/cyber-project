# Windows Host + Kali VirtualBox Host-only Lab

This is the supported academic topology for this project. HSC runs directly on the **main Windows host**; Kali is the only attacker VM. The HSC web dashboard is local to Windows (`127.0.0.1`) while NIDS captures packets on the Windows VirtualBox Host-only adapter.

## Topology

- Windows host: `192.168.56.1/24` (example; use the address configured in VirtualBox)
- Kali VM: `192.168.56.101/24` (example; use the address assigned to Kali)
- VirtualBox: both ends connected to the same Host-only Network
- HSC dashboard: `http://127.0.0.1:5000` on Windows
- NIDS: live capture on the selected Host-only interface; PCAP replay is disabled

## 1. VirtualBox network

1. Open VirtualBox Network Manager and create a Host-only Network.
2. Configure its IPv4 address, for example `192.168.56.1`, mask `255.255.255.0`.
3. Enable DHCP or configure Kali with a static address in the same `/24` subnet.
4. Set Kali VM > Settings > Network > Adapter 1 > Attached to: **Host-only Adapter** and select that network.
5. Optional: use Adapter 2 as NAT for Kali internet access. Do not bridge the lab interface to a physical LAN.

## 2. Windows host setup

1. Install Python 3.11+ (64-bit).
2. Install the current Npcap release from the official Npcap site. Enable **WinPcap API-compatible mode** during installation.
3. Extract this project to a writable folder.
4. Open **Command Prompt as Administrator** in the project folder.
5. Run `host\start_lab.bat`. The launcher lists Scapy interfaces and their IPv4 addresses. Select the adapter whose address is the Host-only IP (for example `192.168.56.1`).
6. Open `http://127.0.0.1:5000` in the Windows browser.

The launcher explicitly sets `HSC_PCAP_REPLAY=0`, `HSC_HOME_IP` to the selected Host-only address, and `HSC_CAPTURE_IFACE` to the selected Scapy interface. It does not bind the dashboard to the lab network.

## 3. Kali setup and connectivity

On Kali:

```bash
ip -4 addr
ping -c 3 192.168.56.1
sudo apt update
sudo apt install -y nmap
```

Replace `192.168.56.1` with the Windows Host-only address shown by `ipconfig`.

## 4. Safe first network test

With HSC running, execute a bounded SYN scan against your own Windows host:

```bash
sudo nmap -sS -Pn -T2 --max-retries 1 --scan-delay 100ms -p 22,80,135,139,443,445,3389,5000 192.168.56.1
```

The NIDS port-scan rule is based on observed destination ports and its configured time window/threshold. A short scan may not cross that threshold; if so, run a slightly broader, still rate-limited scan against this lab host only. Do not scan networks or machines you do not own or have permission to test.

## 5. Host-level demonstrations

Ransomware and infostealer examples in this project are host-side simulations. Use the dashboard's simulation controls or the documented `data/ransomware_demo.py` and `data/infostealer_demo.py` scripts on Windows. These are not network attacks launched from Kali and should be described as simulated endpoint events.

## 6. Troubleshooting

- **No packets processed:** confirm the selected Scapy interface IP matches the Host-only adapter; verify Kali can ping it; run the launcher elevated; confirm Npcap is installed.
- **No Scapy interfaces:** reinstall Npcap with WinPcap compatibility enabled, then reboot if requested.
- **Dashboard does not open:** check whether port 5000 is already in use; the dashboard is intentionally local at `127.0.0.1`.
- **Kali cannot ping Windows:** check both are on the same Host-only network and inspect Windows firewall rules. Do not disable the firewall globally; create only narrowly scoped lab rules if needed.
- **No port-scan alert:** check packet counters and selected interface first. Detection is threshold-based; a port scan is not guaranteed to trigger on a very small number of probes.

## Scope and limitations

- NIDS observes traffic visible to the Windows Host-only interface. It does not see unrelated Wi-Fi traffic or all traffic inside Kali.
- Windows Endpoint Guardian watches the configured Windows protected folder. It does not monitor Kali's filesystem.
- The dashboard is not exposed to Kali; only the NIDS sensor listens to the selected network interface.
- This setup is intended for a controlled academic lab. High-rate flooding, ARP poisoning, and disruptive modes are not needed for the presentation and are intentionally not part of the recommended test sequence.
