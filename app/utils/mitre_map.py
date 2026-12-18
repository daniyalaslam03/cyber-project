"""
MITRE ATT&CK Mapping
===================
Maps HSC alert types to MITRE ATT&CK technique IDs.

F6: mappings are approximate, educational justifications - the official
reference (attack.mitre.org) should always be checked before citing a
mapping. Several alert types have no clean official equivalent (e.g.
synthetic flood rules, ML heuristics); those map to T0000 /
"Unmapped (experimental)" instead of a forced guess.

Historical note (viva): T1043 "Commonly Used Port" was removed in this
pass because the technique is deprecated upstream; the old TCP_ANOMALY
entry that used it now falls through to the unmapped bucket.
"""

MITRE_MAP = {
    # Scan / flood families. DoS sub-technique .001 = Network DoS; the
    # generic DDOS rule maps to the parent technique.
    "PORT_SCAN":        ("T1046", "Network Service Scanning"),
    "SYN_FLOOD":        ("T1498.001", "Network Denial of Service"),
    "ICMP_FLOOD":       ("T1498.001", "Network Denial of Service"),
    "UDP_FLOOD":        ("T1498.001", "Network Denial of Service"),
    "DNS_FLOOD":        ("T1498.001", "Network Denial of Service"),
    "DDOS":             ("T1498", "Network Denial of Service"),
    # Impact family.
    "RANSOMWARE":       ("T1486", "Data Encrypted for Impact"),
    # Credential access. NOTE: in this project INFOSTEALER alerts come from
    # the guardian honeytoken demo (synthetic file access simulation), not
    # from a real password store - the mapping is illustrative only.
    "INFOSTEALER":      ("T1555.003", "Credentials from Password Stores"),
    # Collection / C2 family. Beaconing detections approximate C2
    # channel behaviour (Application Layer Protocol); T1071 has no
    # "beaconing" sub-technique, so the parent ID is used.
    "BEACONING":        ("T1071", "Application Layer Protocol"),
    "C2_BEACON":        ("T1071", "Application Layer Protocol"),
    # Initial access family.
    "PAYLOAD_SUSPICIOUS": ("T1190", "Exploit Public-Facing Application"),
    # Defense evasion / lateral movement family.
    "ARP_SPOOF":        ("T1557.002", "ARP Spoofing"),
    "MITM":             ("T1557", "Adversary-in-the-Middle"),
    # No clean official technique for experimental / heuristic types.
    "ML_ANOMALY":       ("T0000", "Unmapped (experimental)"),
    "ANOMALY":          ("T0000", "Unmapped (experimental)"),
    "TCP_ANOMALY":      ("T0000", "Unmapped (experimental)"),
}


def get_mitre_info(alert_type: str) -> dict:
    """Return MITRE ID and technique name for an alert type.

    Unknown types never raise: they fall back to T0000 so a new alert
    type cannot break alert rendering or the evaluation pipeline.
    """
    entry = MITRE_MAP.get(str(alert_type).upper(), ("T0000", "Unknown Technique"))
    return {
        "mitre_id": entry[0],
        "technique": entry[1],
    }
