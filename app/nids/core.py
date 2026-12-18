"""
NIDS Bridge - Connects your existing NIDS code to the HSC Orchestrator.

Supports both live sniffing (when scapy/libpcap is available) and offline
PCAP replay for demos that must work without admin rights / a real NIC.
"""

import sys
import os
import threading
import time
import logging

# Console-logging setup: keep the same stdout destination the old bare
# print() calls used, but route messages through the logging module so
# verbosity can be controlled without code changes.
logger = logging.getLogger("hsc.nids")
if not logger.handlers:
    _handler = logging.StreamHandler(sys.stdout)
    _handler.setFormatter(logging.Formatter("[NIDS] %(message)s"))
    logger.addHandler(_handler)
logger.setLevel(logging.INFO)
logger.propagate = False

# Add the nids directory to path so user's NIDS module can be imported
NIDS_DIR = os.path.dirname(os.path.abspath(__file__))
if NIDS_DIR not in sys.path:
    sys.path.insert(0, NIDS_DIR)

try:
    logging.getLogger("scapy").setLevel(logging.ERROR)
    from Network_Intrusion_Detection_System import process_packet, HOME_IP, THRESHOLDS
    import Network_Intrusion_Detection_System as nids_module
    from scapy.all import sniff, rdpcap
    NIDS_AVAILABLE = True
    PLAYBACK_AVAILABLE = True
except ImportError as e:
    logger.error("NIDS Import Error: %s", e)
    NIDS_AVAILABLE = False
    PLAYBACK_AVAILABLE = False


class HSCNidsWrapper:
    """Wraps your NIDS process_packet() and pushes alerts into HSC."""

    def __init__(self, alert_callback):
        self.alert_callback = alert_callback
        self.running = False
        self.alert_cooldown_seconds = 5.0
        self._alert_lock = threading.Lock()
        self._last_alert_time = {}
        # F8: _last_alert_time used to grow without bound (one entry per
        # (type, src, dst, proto) key ever seen). Evict the oldest entries
        # once the dict exceeds the cap so a long live session stays
        # constant-memory.
        self.max_alert_state_keys = 512
        # F8: processing counters. The replay loop and the live callback
        # both increment these; stop() logs the summary line
        # "processed N packets, M rule errors" instead of silently
        # swallowing rule failures.
        self.packets_processed = 0
        self.rule_errors = 0
        self.pcap_path = None
        self.pcap_loop = False
        # Clock model (task 4.1):
        #  - live sniffing: rule windows and alert cooldown use wall/monotonic time
        #  - PCAP replay:   they use the *recorded* packet time, so results are
        #    identical at any replay speed
        self.use_packet_time = False
        self.last_packet_time = 0.0
        # Mocking the 'app' object your code expects (provides .get() for thresholds)
        self.syn_var = type('Mock', (), {'get': lambda *a, **kw: THRESHOLDS["syn_rate"]})()
        self.port_scan_var = type('Mock', (), {'get': lambda *a, **kw: THRESHOLDS["port_scan_ports"]})()
        self.udp_var = type('Mock', (), {'get': lambda *a, **kw: THRESHOLDS["udp_rate"]})()
        self.icmp_var = type('Mock', (), {'get': lambda *a, **kw: THRESHOLDS["icmp_rate"]})()
        self.dns_var = type('Mock', (), {'get': lambda *a, **kw: THRESHOLDS["dns_rate"]})()

    def generate_alert(self, src, dst, proto, sport, dport, attack_type, severity, details=""):
        """This replaces your original GUI-based alert generator."""
        # Packet rules can remain true for every packet in a flood/scan. Emit a
        # single incident per source, target, type, and protocol during the
        # cooldown to prevent the feed and risk score being inflated by repeats.
        key = (str(attack_type).upper(), str(src), str(dst), str(proto).upper())
        # In replay mode the cooldown must follow the recorded packet clock too,
        # otherwise it behaves differently at different replay speeds.
        if self.use_packet_time:
            now = self.last_packet_time
        else:
            now = time.monotonic()
        with self._alert_lock:
            if now - self._last_alert_time.get(key, float("-inf")) < self.alert_cooldown_seconds:
                return
            # F8: move-to-end + evict. Re-inserting the key puts it at the
            # end of the dict's insertion order; oldest keys past the cap
            # are dropped so the state stays bounded.
            self._last_alert_time.pop(key, None)
            self._last_alert_time[key] = now
            if len(self._last_alert_time) > self.max_alert_state_keys:
                overflow = len(self._last_alert_time) - self.max_alert_state_keys
                for old_key in list(self._last_alert_time)[:overflow]:
                    self._last_alert_time.pop(old_key, None)
        alert = {
            "source": "NIDS",
            "type": attack_type,
            "severity": severity,
            "src_ip": src,
            "dst_ip": dst,
            "proto": proto,
            "sport": sport,
            "dport": dport,
            "details": details,
            "timestamp": __import__("datetime").datetime.now().strftime("%H:%M:%S")
        }
        self.alert_callback(alert)

    def start_sniffing(self, iface="Wi-Fi"):
        """Live sniffing on the given interface. Blocks until running=False."""
        self.running = True
        # Live mode: wall clock for rule windows and cooldown.
        self.use_packet_time = False
        logger.info("NIDS Sniffer starting on %s...", iface)

        def packet_callback(pkt):
            if not self.running:
                return
            self.packets_processed += 1
            try:
                process_packet(pkt, self)
            except Exception as e:
                # F8: never fail silently - count and log the rule error
                # so the stop() summary reports "M rule errors".
                self.rule_errors += 1
                logger.warning("Rule error on packet: %s", e)

        # Use short capture windows so stop() can terminate the live sniffer
        # promptly. A single blocking sniff() otherwise leaves a daemon thread
        # alive until traffic arrives or the process exits.
        while self.running:
            sniff(
                iface=iface,
                prn=packet_callback,
                store=False,
                timeout=1,
            )

    def start_pcap_replay(self, pcap_path, loop=True, delay=0.01, speed="fast"):
        """Replay a pre-recorded PCAP file through process_packet.

        Each packet in the PCAP is fed to process_packet (the same path as
        live sniffing), so all NIDS detection rules fire identically.

        speed:
          - "fast" (default): feed packets back-to-back; ``delay`` is only a
            small display throttle. Detection uses the recorded packet time,
            so results no longer depend on speed or delay.
          - "realtime": throttle to the recorded packet spacing (capped at
            0.05 s per gap) so the feed appears to run in real time.
        """
        self.pcap_path = pcap_path
        self.pcap_loop = loop
        self.running = True
        # Replay mode: rule windows and the alert cooldown follow the
        # recorded packet time (task 4.1).
        self.use_packet_time = True
        self.last_packet_time = 0.0
        # Task 6.1: replay must never append packet-by-packet captures to
        # the read-only pcaps/ directory. write_pcap() checks this module
        # global at call time, so flipping it here disables capture export
        # for this replay (and anything else running in this process).
        if NIDS_AVAILABLE:
            nids_module.PCAP_SAVE_ENABLED = False

        def replay():
            prev_time = 0.0
            while self.running:
                if not os.path.exists(pcap_path):
                    logger.warning("PCAP not found: %s", pcap_path)
                    return
                try:
                    pkts = rdpcap(pcap_path)
                    logger.info("Replaying %d packets from %s", len(pkts), os.path.basename(pcap_path))
                    for pkt in pkts:
                        if not self.running:
                            break
                        # Track the recorded packet clock before processing so
                        # get_now()/generate_alert() see this packet's time.
                        t = float(pkt.time)
                        if t > 0:
                            self.last_packet_time = t
                        self.packets_processed += 1
                        try:
                            process_packet(pkt, self)
                        except Exception as e:
                            # F8: count and log rule errors instead of
                            # swallowing them; stop() reports the totals.
                            self.rule_errors += 1
                            logger.warning("Rule error on packet: %s", e)
                        if speed == "realtime":
                            # Display-only throttle: sleep for the recorded gap
                            # between this packet and the previous one.
                            gap = t - prev_time
                            if gap > 0:
                                time.sleep(min(gap, 0.05))
                            if t > 0:
                                prev_time = t
                        else:
                            time.sleep(delay)
                    if not loop:
                        break
                    logger.info("PCAP replay loop complete; restarting...")
                    time.sleep(1)
                except Exception as e:
                    logger.error("PCAP replay error: %s", e)
                    break

        self.replay_thread = threading.Thread(target=replay, daemon=True)
        self.replay_thread.start()

    def stop(self):
        self.running = False
        # F8: report the processing summary once, instead of the silent
        # except-pass behaviour of the original code.
        if not getattr(self, "_stop_logged", False):
            self._stop_logged = True
            logger.info(
                "NIDS wrapper stopped: processed %d packets, %d rule errors",
                self.packets_processed, self.rule_errors,
            )


def run_nids_analysis(pcap_path: str):
    """
    One-off NIDS analysis on a PCAP file.
    Returns list of alerts generated. Uses HSCNidsWrapper to process packets.
    """
    alerts = []
    
    # Create wrapper with alert collection callback
    def collect_alert(alert):
        alerts.append(dict(alert))
    
    wrapper = HSCNidsWrapper(collect_alert)
    wrapper.start_pcap_replay(pcap_path, loop=False, delay=0.001)
    wrapper.replay_thread.join(timeout=120)
    if wrapper.replay_thread.is_alive():
        wrapper.stop()
        raise TimeoutError(f"Replay timed out for {pcap_path}")
    wrapper.stop()
    
    return alerts
