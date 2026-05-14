"""
packet_sniffer.py — Real-Time Network Packet Capture & Analysis
AI-Powered Network Intrusion Detection System

Runs in a background thread. In 'live' mode uses Scapy to sniff packets.
In 'demo' mode generates synthetic traffic — no admin rights required.
"""

from __future__ import annotations

import random
import threading
import time
from collections import deque
from datetime import datetime
from typing import Callable, Optional

from config import config
from detection_engine import detection_engine
from logger import get_module_logger
from threat_intel import threat_intel
from utils import (
    extract_features_from_dict,
    extract_features_from_packet,
    generate_simulated_packet,
    flags_to_str,
    PROTOCOL_MAP,
)

log = get_module_logger("packet_sniffer")


class PacketSniffer:
    """
    Network packet capture engine with ML-backed analysis.

    Modes:
      - demo: synthetic traffic generation (no privileges needed)
      - live: real Scapy packet sniffing (requires Npcap/admin on Windows)
    """

    def __init__(self, alert_callback: Optional[Callable] = None,
                 event_callback: Optional[Callable] = None):
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._running = False
        self._mode = "demo"  # 'demo' | 'live'

        # Callbacks invoked on detection events
        self._alert_cb  = alert_callback   # called with alert_dict
        self._event_cb  = event_callback   # called with event_dict

        # Rolling stats — thread-safe via deque
        self._pkt_timestamps: deque = deque(maxlen=1000)
        self._byte_sizes: deque = deque(maxlen=1000)

        # Cumulative counters
        self.total_packets    = 0
        self.total_alerts     = 0
        self.total_bytes      = 0
        self._protocol_counts = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}

    # ── Control ─────────────────────────────────────────────────────────────────

    def start(self, mode: str = "demo", interface: str = "") -> bool:
        """
        Start packet capture in the given mode.

        Args:
            mode:      'demo' | 'live'
            interface: network interface name (live mode only)

        Returns:
            True if started successfully.
        """
        if self._running:
            log.warning("Sniffer already running.")
            return False

        self._mode = mode
        self._stop_event.clear()

        if mode == "live":
            target = self._run_live
            kwargs = {"interface": interface or config.CAPTURE_INTERFACE}
        else:
            target = self._run_demo
            kwargs = {}

        self._thread = threading.Thread(
            target=target, kwargs=kwargs, daemon=True, name="nids-sniffer"
        )
        self._thread.start()
        self._running = True
        log.info("🚀 Packet sniffer started in [%s] mode.", mode.upper())
        return True

    def stop(self) -> None:
        """Signal the sniffer thread to stop gracefully."""
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)
        self._running = False
        log.info("🛑 Packet sniffer stopped.")

    @property
    def is_running(self) -> bool:
        return self._running and not self._stop_event.is_set()

    def simulate_attack_burst(self, attack_type: str, count: int = 25) -> None:
        """Inject a burst of attack traffic into the pipeline."""
        if not self._running:
            return
        log.warning("Injecting simulated attack: %s (%d pkts)", attack_type, count)
        
        def push_burst():
            for i in range(count):
                pkt = {
                    "protocol": "TCP",
                    "flags": "S",
                    "packet_size": 1500,
                    "ttl": 64,
                    "src_ip": "192.168.1.100",
                    "dst_ip": "10.0.0.5",
                    "src_port": random.randint(1024, 65535),
                    "dst_port": 80,
                    "timestamp": time.time(),
                }
                
                if attack_type == "SYN Flood":
                    pkt["src_ip"] = f"10.0.0.{random.randint(10, 250)}"
                    pkt["packet_size"] = 64
                elif attack_type == "Port Scan":
                    pkt["dst_port"] = 20 + i
                    pkt["packet_size"] = 64
                    pkt["src_ip"] = "192.168.1.50"
                elif attack_type == "Botnet C2":
                    pkt["protocol"] = "UDP"
                    pkt["dst_port"] = random.choice([53, 443])
                    pkt["packet_size"] = 550
                    pkt["src_ip"] = "10.0.0.5"
                    pkt["dst_ip"] = "45.33.32.156"  # Mock bad IP
                elif attack_type == "Data Exfiltration":
                    pkt["src_ip"] = "10.0.0.5"
                    pkt["dst_ip"] = "172.16.0.100"
                    pkt["packet_size"] = 4000
                    pkt["flags"] = "PA"
                    
                self._process_packet_dict(pkt)
                time.sleep(0.02)
                
        # Run burst asynchronously so API doesn't block
        threading.Thread(target=push_burst, daemon=True).start()

    # ── Demo Mode ───────────────────────────────────────────────────────────────

    def _run_demo(self) -> None:
        """Generate synthetic packets at DEMO_PACKET_RATE packets/sec."""
        log.info("Demo mode active. Generating ~%.1f pkts/sec.", config.DEMO_PACKET_RATE)
        interval = 1.0 / max(0.1, config.DEMO_PACKET_RATE)

        while not self._stop_event.is_set():
            pkt = generate_simulated_packet()
            self._process_packet_dict(pkt)
            time.sleep(interval + random.uniform(-interval * 0.3, interval * 0.3))

    # ── Live Mode ───────────────────────────────────────────────────────────────

    def _run_live(self, interface: str = "") -> None:
        """Capture real packets with Scapy."""
        try:
            from scapy.all import sniff, conf as scapy_conf
            scapy_conf.verb = 0

            kwargs = {
                "prn":     self._process_scapy_packet,
                "filter":  config.CAPTURE_FILTER,
                "timeout": config.CAPTURE_TIMEOUT,
                "store":   False,
            }
            if interface:
                kwargs["iface"] = interface

            log.info("Starting live capture on interface: %s", interface or "auto")
            while not self._stop_event.is_set():
                sniff(**kwargs)

        except PermissionError:
            log.error("Permission denied — live capture requires admin/root. Falling back to demo.")
            self._mode = "demo"
            self._run_demo()
        except ImportError:
            log.error("Scapy not available. Falling back to demo mode.")
            self._run_demo()
        except Exception as exc:
            log.error("Live sniffer error: %s", exc, exc_info=True)
            self._run_demo()

    def _process_scapy_packet(self, packet) -> None:
        """Handle a raw Scapy packet."""
        try:
            from scapy.layers.inet import IP, TCP, UDP, ICMP

            if not packet.haslayer(IP):
                return

            ip = packet["IP"]
            proto_num = ip.proto
            proto = PROTOCOL_MAP.get(proto_num, "OTHER")

            src_port = dst_port = None
            flags_str = ""

            if packet.haslayer(TCP):
                tcp = packet["TCP"]
                src_port = tcp.sport
                dst_port = tcp.dport
                try:
                    flags_str = flags_to_str(int(tcp.flags))
                except Exception:
                    flags_str = str(tcp.flags)

            elif packet.haslayer(UDP):
                udp = packet["UDP"]
                src_port = udp.sport
                dst_port = udp.dport

            pkt_dict = {
                "src_ip":      str(ip.src),
                "dst_ip":      str(ip.dst),
                "src_port":    src_port,
                "dst_port":    dst_port,
                "protocol":    proto,
                "packet_size": len(packet),
                "flags":       flags_str,
                "ttl":         ip.ttl,
                "timestamp":   time.time(),
            }

            # Try ML features from real packet first
            features = extract_features_from_packet(packet)
            if features is None:
                features = extract_features_from_dict(pkt_dict)

            self._analyze_and_dispatch(pkt_dict, features)

        except Exception as exc:
            log.debug("Packet processing error: %s", exc)

    def _process_packet_dict(self, pkt: dict) -> None:
        """Handle a synthetic packet dictionary (demo mode)."""
        features = extract_features_from_dict(pkt)
        self._analyze_and_dispatch(pkt, features)

    def _analyze_and_dispatch(self, pkt: dict, features) -> None:
        """Run detection pipeline and dispatch callbacks."""
        self.total_packets += 1
        pkt_size = pkt.get("packet_size", 64)
        self.total_bytes += pkt_size
        proto = pkt.get("protocol", "OTHER")
        if proto in self._protocol_counts:
            self._protocol_counts[proto] += 1
        else:
            self._protocol_counts["OTHER"] += 1

        now = time.time()
        self._pkt_timestamps.append(now)
        self._byte_sizes.append(pkt_size)

        # ── Network Event record ─────────────────────────────────────────────────
        event = {
            "timestamp":   datetime.utcnow().isoformat(),
            "src_ip":      pkt.get("src_ip", "?"),
            "dst_ip":      pkt.get("dst_ip", "?"),
            "src_port":    pkt.get("src_port"),
            "dst_port":    pkt.get("dst_port"),
            "protocol":    proto,
            "packet_size": pkt_size,
            "flags":       pkt.get("flags", ""),
            "ttl":         pkt.get("ttl"),
            "is_flagged":  False,
        }

        # ── Threat Intel check ─────────────────────────────────────────────────
        threat = threat_intel.analyze(pkt)

        # ── ML Detection ──────────────────────────────────────────────────────
        ml_result = detection_engine.predict(features) if features is not None else {}

        # Synthesize alert if either engine fires
        alert = None
        if threat:
            alert = self._build_alert(pkt, threat["attack_type"],
                                       threat["severity"], threat["confidence"],
                                       ml_result.get("anomaly_score", 0.0),
                                       threat["description"], threat["source"])
        elif ml_result.get("should_alert"):
            label = ml_result.get("label", "Unknown")
            conf  = ml_result.get("confidence", 0.5)
            sev   = ml_result.get("severity", "MEDIUM")
            desc  = (
                f"ML engine detected {label} with {conf*100:.1f}% confidence. "
                f"Anomaly score: {ml_result.get('anomaly_score', 0.0):.3f}"
            )
            alert = self._build_alert(pkt, label, sev, conf,
                                       ml_result.get("anomaly_score", 0.0),
                                       desc, "ml_engine")

        if alert:
            self.total_alerts += 1
            event["is_flagged"] = True
            self._save_alert(alert)
            if self._alert_cb:
                self._alert_cb(alert)

        if self._event_cb:
            self._event_cb(event)

    @staticmethod
    def _build_alert(pkt: dict, attack_type: str, severity: str,
                     confidence: float, anomaly_score: float,
                     description: str, source: str) -> dict:
        return {
            "timestamp":     datetime.utcnow().isoformat(),
            "src_ip":        pkt.get("src_ip", "?"),
            "dst_ip":        pkt.get("dst_ip", "?"),
            "src_port":      pkt.get("src_port"),
            "dst_port":      pkt.get("dst_port"),
            "protocol":      pkt.get("protocol", "TCP"),
            "attack_type":   attack_type,
            "severity":      severity,
            "confidence":    round(confidence, 4),
            "anomaly_score": round(anomaly_score, 4),
            "packet_size":   pkt.get("packet_size"),
            "flags":         pkt.get("flags", ""),
            "description":   description,
            "source":        source,
            "acknowledged":  False,
            "resolved":      False,
        }

    @staticmethod
    def _save_alert(alert: dict) -> None:
        """Persist alert to the database (non-blocking best-effort)."""
        try:
            from database import Alert, db_session
            with db_session() as session:
                session.add(Alert(**{
                    k: alert[k] for k in alert
                    if k != "timestamp"  # let ORM default handle
                }))
        except Exception as exc:
            log.debug("Alert DB save error: %s", exc)

    # ── Stats ───────────────────────────────────────────────────────────────────

    def get_stats(self) -> dict:
        """Return rolling statistics for the dashboard."""
        now = time.time()
        window = 5.0  # seconds for rolling average

        # Packets/sec
        recent_pkts = [t for t in self._pkt_timestamps if now - t <= window]
        pps = len(recent_pkts) / window

        # Bytes/sec — pair with timestamps
        paired = list(zip(list(self._pkt_timestamps)[-len(recent_pkts):], list(self._byte_sizes)[-len(recent_pkts):]))
        bps = sum(b for _, b in paired) / window

        return {
            "running":          self.is_running,
            "mode":             self._mode,
            "total_packets":    self.total_packets,
            "total_alerts":     self.total_alerts,
            "total_bytes":      self.total_bytes,
            "packets_per_sec":  round(pps, 2),
            "bytes_per_sec":    round(bps, 2),
            "protocols":        dict(self._protocol_counts),
            "detection_stats":  detection_engine.get_stats(),
            "threat_intel_stats": threat_intel.get_stats(),
        }


# Module-level singleton
packet_sniffer = PacketSniffer()
