"""Send a safe, synthetic ransomware alert to a local HSC dashboard."""
import json
from urllib.error import URLError
from urllib.request import Request, urlopen


def main():
    payload = {
        "type": "RANSOMWARE",
        "severity": "CRITICAL",
        "src_ip": "localhost",
        "dst_ip": "localhost",
        "details": "Synthetic ransomware alert; no files were changed.",
        "file": "demo/document.txt (simulated)",
    }
    request = Request(
        "http://127.0.0.1:5000/api/inject_alert",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=5) as response:
            print(f"Synthetic ransomware alert sent (HTTP {response.status}).")
    except URLError as exc:
        print(f"Could not reach HSC at 127.0.0.1:5000: {exc}")
        print("Start the dashboard first, or use its Simulate Ransomware button.")


if __name__ == "__main__":
    main()
