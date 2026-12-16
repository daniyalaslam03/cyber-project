"""
ML Anomaly Detector for NIDS
============================
Uses Isolation Forest to detect anomalous network flows that
signature rules might miss (zero-day / slow scans / beacons).
"""

import os
import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

MODEL_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "model",
    "isolation_forest.joblib",
)


def extract_features(packets: list) -> np.ndarray:
    """
    Convert a list of packet dicts into a feature matrix.
    Features: [packet_rate, unique_dst_ports, avg_payload_size, tcp_flag_ratio]
    """
    if not packets:
        return np.zeros((1, 4))

    rates = [p.get("rate", 0) for p in packets]
    ports = [p.get("unique_ports", 0) for p in packets]
    sizes = [p.get("payload_size", 0) for p in packets]
    flags = [p.get("flag_ratio", 0) for p in packets]

    return np.array([[np.mean(rates), np.mean(ports), np.mean(sizes), np.mean(flags)]])


def train_model(normal_packets: list, save_path: str = MODEL_PATH):
    """Train Isolation Forest on normal traffic and save to disk."""
    os.makedirs(os.path.dirname(save_path), exist_ok=True)
    X = extract_features(normal_packets)
    model = IsolationForest(contamination=0.1, random_state=42)
    model.fit(X)
    joblib.dump(model, save_path)
    return model


def detect_anomaly(packets: list, model_path: str = MODEL_PATH) -> bool:
    """
    Returns True if the traffic is anomalous.
    Loads saved model; if none exists, returns False (safe default).
    """
    if not os.path.exists(model_path):
        return False
    model = joblib.load(model_path)
    X = extract_features(packets)
    prediction = model.predict(X)
    return prediction[0] == -1  # -1 = anomaly