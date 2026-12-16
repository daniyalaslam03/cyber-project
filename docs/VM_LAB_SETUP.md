# VM Lab Setup — Real Dual-VM Deployment

This guide walks you through setting up a **real attacker/victim lab** where:
- **Victim VM**: Windows 10/11 running HSC as a standalone EXE (no Python needed)
- **Attacker VM**: Kali Linux generating selected network test traffic

The victim HSC dashboard will display **live alerts** from real traffic sent by the attacker.

---

## 1. Network Topology

```
┌─────────────────────────────────────────────────────────────┐
│                    SHARED VM NETWORK                          │
│   (Host-only or NAT network in VirtualBox/VMware)             │
│                                                               │
│   ┌──────────────────┐            ┌──────────────────┐      │
│   │   VICTIM VM      │            │   ATTACKER VM    │      │
│   │   Windows 10/11  │◄──────────►│   Kali Linux     │      │
│   │   IP: 192.168.x.y│  real      │   IP: 192.168.x.z│      │
│   │   Runs HSC EXE   │  traffic   │   Runs scapy     │      │
│   │   Dashboard :5000│            │   attack scripts │      │
│   └──────────────────┘            └──────────────────┘      │
└─────────────────────────────────────────────────────────────┘
```

**Key requirement**: Both VMs must be on the **same L2 segment** (Host-only adapter in VirtualBox, or VMnet1 in VMware). Ping must work both ways.

---

## 2. Victim VM Setup (Windows 10/11)

### Option A: Run from Source (Python required)
```cmd
# On victim Windows VM
git clone <your-repo>
cd hsc-security-center
pip install -r requirements.txt
set HSC_HOST=0.0.0.0
python victim/launch_hsc.py
```

The app binds to localhost by default. Use `HSC_HOST=0.0.0.0` only on an isolated host-only lab network, and restrict port 5000 in the VM firewall. Firewall blocking actions are disabled unless `HSC_ENABLE_FIREWALL=1` is set.

### Option B: Standalone EXE (Recommended for presentation)

**On your HOST machine (where you develop):**
```cmd
cd hsc-security-center\victim
pip install pyinstaller
build_exe.bat
```
This produces `dist/HSC_Victim.exe`.

**Copy `HSC_Victim.exe` to the victim VM** (e.g., via shared folder, USB, or network share).

**On victim VM:**
```cmd
# Create protected folder anywhere (e.g., C:\HSC_Protected)
mkdir C:\HSC_Protected
# Run the EXE - it will ask which interface to sniff
HSC_Victim.exe
```

The EXE will:
1. List available NICs with their IPs
2. Let you pick the one connected to the attacker VM
3. Start dashboard at `http://<victim-ip>:5000`
4. Start Guardian watching `C:\HSC_Protected` (or wherever you configure)

> **Note**: The EXE build includes `data/sample_attacks.pcap` for fallback replay mode if you want to demo without live traffic.

---

## 3. Attacker VM Setup (Kali Linux)

```bash
# On attacker Kali VM
git clone <your-repo>
cd hsc-security-center/attacker
pip install scapy

# Test connectivity
ping <victim-ip>

# Run attack toolkit (see modes below)
sudo python attacker_toolkit.py --victim <victim-ip> --port-scan
```

> **ARP Spoofing requires root**: `sudo python attacker_toolkit.py --victim <victim-ip> --arp-spoof`

---

## 4. Attack Modes (attacker_toolkit.py)

| Flag | Attack | Detection on Victim |
|------|--------|---------------------|
| `--port-scan` | TCP SYN scan on 13 common ports | NIDS: `PORT_SCAN` (T1046) |
| `--syn-flood` | SYN flood DoS on port 80 | NIDS: `SYN_FLOOD` (T1498) |
| `--icmp-flood` | ICMP echo flood (ping flood) | NIDS: `ICMP_FLOOD` (T1498) |
| `--udp-flood` | UDP flood to random ports | NIDS: `UDP_FLOOD` (T1498) |
| `--dns-flood` | DNS query flood to port 53 | NIDS: `DNS_FLOOD` (T1498) |
| `--arp-spoof` | ARP poisoning (needs root + same L2) | NIDS: `ARP_SPOOF` (T1557) |
| `--beaconing` | C2-style periodic HTTP beacons | NIDS: `C2_BEACON` (T1071) |
| `--all` | All traffic scenarios, including disruptive floods | Use only on an isolated lab network |

---

## 5. Host-Level Attacks (Ransomware + Infostealer)

Use the dashboard's **Simulate Ransomware** and **Simulate Infostealer** buttons for synthetic alerts. These examples do not encrypt files or read credential stores.

### Optional local synthetic alert scripts
```cmd
# Run on the machine hosting HSC
python data/ransomware_demo.py      # Sends a synthetic alert to localhost:5000
python data/infostealer_demo.py     # Sends a synthetic alert to localhost:5000
```

### Network-only orchestrator
```cmd
# From your host (if both VMs reachable)
python run_full_demo.py --victim <victim-ip>
```

This sends network traffic only. It does not run host file simulations on the attacker machine.

---

## 6. Expected Dashboard Results

For a basic presentation, run a port scan and use the dashboard's synthetic host alert controls. Live network detections depend on the selected interface and NIDS thresholds; the host controls create labeled synthetic alerts.

| Attack | NIDS Alert | MITRE | Severity |
|--------|------------|-------|----------|
| Port scan | `PORT_SCAN` | T1046 | LOW |
| SYN flood | `SYN_FLOOD` | T1498 | HIGH |
| ICMP flood | `ICMP_FLOOD` | T1498 | MEDIUM |
| UDP flood | `UDP_FLOOD` | T1498 | MEDIUM |
| DNS flood | `DNS_FLOOD` | T1498 | MEDIUM |
| ARP spoof | `ARP_SPOOF` | T1557 | CRITICAL |
| C2 beaconing | `C2_BEACON` | T1071 | MEDIUM |
| Ransomware files | `RANSOMWARE` | T1486 | CRITICAL |
| Infostealer files | `INFOSTEALER` | T1555 | CRITICAL |

---

## 7. Troubleshooting

| Issue | Fix |
|-------|-----|
| Victim can't ping attacker | Check both VMs use **Host-only** adapter, not NAT |
| "No libpcap provider" on Windows | HSC EXE handles this; if running from source, ensure Npcap is installed |
| ARP spoof not working | Requires `sudo` + same broadcast domain (Host-only, not NAT) |
| Dashboard shows 0 alerts | Verify HSC is sniffing correct NIC (pick interface matching attacker subnet) |
| Dashboard inaccessible from another VM | Set `HSC_HOST=0.0.0.0` and allow port 5000 only on the isolated lab network |

---

## 8. Quick Demo Script (for presentation)

```bash
# 1. Start victim HSC (on victim VM)
HSC_Victim.exe
# → Note the victim IP shown, e.g., 192.168.56.101

# 2. On attacker Kali
sudo python attacker_toolkit.py --victim 192.168.56.101 --port-scan

# 3. On victim dashboard, click the synthetic ransomware and infostealer controls

# 4. Open browser on victim (or any machine on network)
# http://192.168.56.101:5000
# → Watch live alerts populate, risk score hit 100
# → Click "Export PDF Report" for executive summary
# → Click "Block IP" on any critical alert
```

---

## 9. File Summary for Lab Deployment

```
hsc-security-center/
├── victim/
│   ├── launch_hsc.py          # Source launcher (pick NIC, live sniff)
│   ├── hsc_victim.spec        # PyInstaller spec
│   ├── build_exe.bat          # Build EXE on host
│   └── dist/HSC_Victim.exe    # Output (copy to victim VM)
├── attacker/
│   └── attacker_toolkit.py    # Kali network test traffic generator
├── data/
│   ├── ransomware_demo.py     # Synthetic dashboard alert sender
│   ├── infostealer_demo.py    # Synthetic dashboard alert sender
│   └── sample_attacks.pcap    # Fallback PCAP for replay mode
├── run_full_demo.py           # Network demo orchestrator
└── app/                       # Core HSC (unchanged)
```

---

The dashboard can show live NIDS detections for traffic that matches its configured rules, plus clearly synthetic host alerts from its demo controls.
