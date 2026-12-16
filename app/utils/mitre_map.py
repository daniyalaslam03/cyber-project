"""
MITRE ATT&CK Mapping
====================
Maps detection alert types to official MITRE ATT&CK technique IDs.
"""

MITRE_MAP = {
    "PORT_SCAN":        ("T1046", "Network Service Scanning"),
    "SYN_FLOOD":        ("T1498", "Network Denial of Service"),
    "ICMP_FLOOD":       ("T1498", "Network Denial of Service"),
    "UDP_FLOOD":        ("T1498", "Network Denial of Service"),
    "DNS_FLOOD":        ("T1498", "Network Denial of Service"),
    "DDOS":             ("T1498", "Network Denial of Service"),
    "TCP_ANOMALY":      ("T1043", "Commonly Used Port"),
    "PAYLOAD_SUSPICIOUS": ("T1190", "Exploit Public-Facing Application"),
    "ARP_SPOOF":        ("T1557", "Adversary-in-the-Middle"),
    "MITM":             ("T1557", "Adversary-in-the-Middle"),
    "RANSOMWARE":       ("T1486", "Data Encrypted for Impact"),
    "INFOSTEALER":      ("T1555", "Credentials from Password Stores"),
    "ANOMALY":          ("T1071", "Application Layer Protocol"),
    "C2_BEACON":        ("T1071", "Application Layer Protocol"),
    "BEACONING":        ("T1071", "Application Layer Protocol"),
    "ML_ANOMALY":       ("T1190", "Exploit Public-Facing Application"),
}


def get_mitre_info(alert_type: str) -> dict:
    """Return MITRE ID and technique name for an alert type."""
    entry = MITRE_MAP.get(alert_type.upper(), ("T0000", "Unknown Technique"))
    return {
        "mitre_id": entry[0],
        "technique": entry[1],
    }
