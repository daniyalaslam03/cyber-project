"""F6: MITRE ATT&CK mapping tests.

What this file asserts (and nothing more):
  - Every alert type named in the F6 decision maps to the exact technique
    ID decided for the follow-up task.
  - The deprecated T1043 ID no longer appears anywhere in the map.
  - Unknown / unusual inputs never raise (the map falls back to T0000),
    and lookups are case-insensitive.

Run with: python -m pytest tests/test_mitre_map.py -v
"""
from __future__ import annotations

import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.utils.mitre_map import MITRE_MAP, get_mitre_info


class TestF6Mappings:
    def _id(self, alert_type: str) -> str:
        return get_mitre_info(alert_type)["mitre_id"]

    def test_flood_rules_use_dos_subtechnique(self):
        for alert_type in ("SYN_FLOOD", "ICMP_FLOOD", "UDP_FLOOD", "DNS_FLOOD"):
            assert self._id(alert_type) == "T1498.001", alert_type

    def test_generic_ddos_maps_to_parent_technique(self):
        assert self._id("DDOS") == "T1498"

    def test_port_scan(self):
        assert self._id("PORT_SCAN") == "T1046"

    def test_infostealer_maps_to_password_store_subtechnique(self):
        assert self._id("INFOSTEALER") == "T1555.003"

    def test_ransomware(self):
        assert self._id("RANSOMWARE") == "T1486"

    def test_arp_spoof(self):
        assert self._id("ARP_SPOOF") == "T1557.002"

    def test_beaconing_family(self):
        assert self._id("BEACONING") == "T1071"
        assert self._id("C2_BEACON") == "T1071"

    def test_experimental_types_are_unmapped(self):
        for alert_type in ("ML_ANOMALY", "ANOMALY"):
            info = get_mitre_info(alert_type)
            assert info["mitre_id"] == "T0000"
            assert "Unmapped" in info["technique"]

    def test_deprecated_t1043_removed(self):
        assert "T1043" not in [entry[0] for entry in MITRE_MAP.values()]


class TestUnknownTypeSafety:
    def test_unknown_type_falls_back_without_raising(self):
        info = get_mitre_info("TOTALLY_NEW_ATTACK")
        assert info == {"mitre_id": "T0000", "technique": "Unknown Technique"}

    def test_lookup_is_case_insensitive(self):
        assert get_mitre_info("port_scan")["mitre_id"] == "T1046"

    def test_non_string_input_does_not_raise(self):
        # New alert types or malformed payloads must not crash rendering.
        assert get_mitre_info(None)["mitre_id"] == "T0000"
        assert get_mitre_info(123)["mitre_id"] == "T0000"
