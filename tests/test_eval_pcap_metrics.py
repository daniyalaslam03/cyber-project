"""F5: unit tests for the labeled-evaluation helpers in eval_pcap.py.

What this file asserts (and nothing more):
  - compute_label_metrics(): precision/recall/F1 over unique alert types,
    including the zero-denominator edge cases (nothing observed, nothing
    expected, partial overlap).
  - fmt_pct(): None renders as "n/a", floats as rounded percentages.
  - load_labels(): missing file -> {}; "expected": null -> None value;
    a list of labels -> set.
  - The shipped pcaps/labels.json stays well-formed (one entry per
    capture, no nulls left in the current set of files).

No engine import, no PCAP replay, no filesystem mutation.

Run with: python -m pytest tests/test_eval_pcap_metrics.py -v
"""
from __future__ import annotations

import json
import os
import sys

import pytest

# Ensure the project root is importable (same pattern as the other test files).
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import eval_pcap


class TestComputeLabelMetrics:
    def test_full_match(self):
        m = eval_pcap.compute_label_metrics({"A", "B"}, {"A", "B"})
        assert m["tp"] == 2 and m["fp"] == 0 and m["fn"] == 0
        assert m["precision"] == 1.0
        assert m["recall"] == 1.0
        assert m["f1"] == 1.0
        assert m["missing"] == [] and m["false_positives"] == []

    def test_nothing_observed(self):
        """Zero observed types: precision is undefined (None), recall is 0."""
        m = eval_pcap.compute_label_metrics({"A", "B"}, set())
        assert m["precision"] is None
        assert m["recall"] == 0.0
        assert m["f1"] == 0.0
        assert m["fn"] == 2

    def test_nothing_expected(self):
        """Zero expected types: recall is undefined (None), precision is 0."""
        m = eval_pcap.compute_label_metrics(set(), {"A", "B"})
        assert m["precision"] == 0.0
        assert m["recall"] is None
        assert m["f1"] == 0.0
        assert m["fp"] == 2

    def test_partial_overlap(self):
        m = eval_pcap.compute_label_metrics({"A", "B"}, {"B", "C"})
        assert (m["tp"], m["fp"], m["fn"]) == (1, 1, 1)
        assert m["precision"] == 0.5
        assert m["recall"] == 0.5
        assert m["f1"] == 0.5
        assert m["missing"] == ["A"]
        assert m["false_positives"] == ["C"]


class TestFmtPct:
    def test_none(self):
        assert eval_pcap.fmt_pct(None) == "n/a"

    def test_rounds_to_whole_percent(self):
        assert eval_pcap.fmt_pct(0.69) == "69%"
        assert eval_pcap.fmt_pct(1.0) == "100%"


class TestLoadLabels:
    def test_missing_file_returns_empty(self, tmp_path, monkeypatch):
        monkeypatch.setattr(eval_pcap, "LABELS_PATH", tmp_path / "nope.json")
        assert eval_pcap.load_labels() == {}

    def test_null_expected_kept_as_none(self, tmp_path, monkeypatch):
        file = tmp_path / "labels.json"
        file.write_text(json.dumps({
            "labels": [
                {"file": "a.pcap", "expected": ["DDOS"]},
                {"file": "b.pcap", "expected": None, "note": "unlabeled"},
            ]
        }))
        monkeypatch.setattr(eval_pcap, "LABELS_PATH", file)
        labels = eval_pcap.load_labels()
        assert labels["a.pcap"] == {"DDOS"}
        assert labels["b.pcap"] is None

    def test_repo_labels_file_is_well_formed(self):
        """The shipped pcaps/labels.json must label every capture, no nulls."""
        labels = eval_pcap.load_labels()
        assert len(labels) == 11
        assert None not in labels.values()
        # Every entry is a set of alert-type strings.
        for value in labels.values():
            assert isinstance(value, set) and all(isinstance(t, str) for t in value)


class TestShippedLabelsContent:
    def test_v1_and_v2_expectations_match_generator_scenarios(self):
        labels = eval_pcap.load_labels()
        assert labels["sample_attacks.pcap"] == {
            "DDOS", "SYN_FLOOD", "PORT_SCAN", "ICMP_FLOOD", "PAYLOAD_SUSPICIOUS"
        }
        assert labels["sample_attacks_v2.pcap"] == {
            "PORT_SCAN", "ICMP_FLOOD", "PAYLOAD_SUSPICIOUS"
        }
