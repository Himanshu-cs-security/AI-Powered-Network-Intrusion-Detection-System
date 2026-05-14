"""
threat_intel.py — Rule-Based Threat Intelligence Engine
AI-Powered Network Intrusion Detection System

Provides:
  - Hardcoded blocklist (IPs, CIDR ranges, ports)
  - Signature rules (SYN flood, port scan, DNS amplification, etc.)
  - Real-time rate tracking for heuristic detection
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from threading import Lock
from typing import Optional

from config import config
from logger import get_module_logger

log = get_module_logger("threat_intel")

# ── Known Bad IPs (illustrative threat intelligence feed) ──────────────────────
KNOWN_BAD_IPS = {
    "192.0.2.1":    "Test/Documentation range — known scanner",
    "198.51.100.1": "Test/Documentation range — known scanner",
    "203.0.113.1":  "Test/Documentation range — known scanner",
    "10.99.99.1":   "Internal honeypot trigger IP",
}

# ── Suspicious Ports ───────────────────────────────────────────────────────────
SUSPICIOUS_DESTINATION_PORTS = {
    4444:  "Metasploit default shell",
    31337: "Back Orifice RAT",
    1234:  "Common RAT/backdoor",
    6667:  "IRC C2 / Botnet",
    6697:  "IRC over TLS C2",
    9001:  "Tor ORPort",
    9030:  "Tor DirPort",
    12345: "NetBus RAT",
    65535: "Port-scan max",
}

# ── Known Malicious Port Scan Signatures ───────────────────────────────────────
ATTACK_SIGNATURES = [
    {
        "name": "NULL Scan",
        "description": "TCP packet with no flags set — stealth scan technique",
        "match": lambda pkt: pkt.get("protocol") == "TCP" and pkt.get("flags", "") in ("", "NONE"),
        "severity": "HIGH",
        "attack_type": "Port Scan",
    },
    {
        "name": "XMAS Scan",
        "description": "TCP FIN+URG+PSH flags — stealth scan",
        "match": lambda pkt: "FIN" in pkt.get("flags", "") and "URG" in pkt.get("flags", "") and "PSH" in pkt.get("flags", ""),
        "severity": "HIGH",
        "attack_type": "Port Scan",
    },
    {
        "name": "Land Attack",
        "description": "Source IP == Destination IP — DoS technique",
        "match": lambda pkt: pkt.get("src_ip") == pkt.get("dst_ip"),
        "severity": "CRITICAL",
        "attack_type": "DoS Attack",
    },
    {
        "name": "DNS Amplification",
        "description": "Large UDP packet to port 53 from external — amplification DDoS",
        "match": lambda pkt: (
            pkt.get("protocol") == "UDP"
            and pkt.get("dst_port") == 53
            and pkt.get("packet_size", 0) > 512
        ),
        "severity": "HIGH",
        "attack_type": "DoS Attack",
    },
    {
        "name": "Telnet Cleartext Login",
        "description": "Traffic to Telnet port — cleartext protocol",
        "match": lambda pkt: pkt.get("dst_port") == 23,
        "severity": "MEDIUM",
        "attack_type": "Brute Force",
    },
    {
        "name": "SMB Exploit Attempt",
        "description": "Large TCP packet to SMB port 445 — potential EternalBlue/WannaCry",
        "match": lambda pkt: (
            pkt.get("dst_port") == 445
            and pkt.get("packet_size", 0) > 1024
        ),
        "severity": "CRITICAL",
        "attack_type": "Web Attack",
    },
    {
        "name": "SSH Brute Force",
        "description": "Repeated connection to SSH port",
        "match": lambda pkt: pkt.get("dst_port") == 22 and "SYN" in pkt.get("flags", ""),
        "severity": "HIGH",
        "attack_type": "Brute Force",
    },
    {
        "name": "Suspicious RAT Port",
        "description": "Traffic to known RAT/backdoor port",
        "match": lambda pkt: pkt.get("dst_port") in SUSPICIOUS_DESTINATION_PORTS,
        "severity": "CRITICAL",
        "attack_type": "Botnet C2",
    },
]


class ThreatIntelEngine:
    """
    Stateful threat intelligence engine tracking per-IP rate metrics
    and applying signature detection rules.
    """

    def __init__(self):
        self._lock = Lock()
        # Per-source-IP: deque of (timestamp, dst_port) for port-scan detection
        self._port_history: dict[str, deque] = defaultdict(lambda: deque(maxlen=500))
        # Per-source-IP: SYN packet timestamps for SYN-flood detection
        self._syn_history: dict[str, deque] = defaultdict(lambda: deque(maxlen=1000))
        self._stats = {"signature_hits": 0, "ip_blocklist_hits": 0, "rate_alerts": 0}

    # ── Public API ─────────────────────────────────────────────────────────────

    def analyze(self, pkt: dict) -> Optional[dict]:
        """
        Analyze a packet dictionary for threats.

        Args:
            pkt: dict with keys: src_ip, dst_ip, src_port, dst_port,
                 protocol, packet_size, flags, timestamp

        Returns:
            Threat dict if a threat is detected, else None.
            Keys: attack_type, severity, description, source, confidence
        """
        # 1. IP Blocklist check
        threat = self._check_blocklist(pkt)
        if threat:
            return threat

        # 2. Signature rules
        threat = self._check_signatures(pkt)
        if threat:
            return threat

        # 3. Rate-based heuristics
        threat = self._check_rates(pkt)
        if threat:
            return threat

        return None

    # ── Private Checks ─────────────────────────────────────────────────────────

    def _check_blocklist(self, pkt: dict) -> Optional[dict]:
        src = pkt.get("src_ip", "")
        if src in KNOWN_BAD_IPS:
            self._stats["ip_blocklist_hits"] += 1
            return {
                "attack_type": "Threat Intel Match",
                "severity": "CRITICAL",
                "description": f"Source IP {src} matches threat intelligence: {KNOWN_BAD_IPS[src]}",
                "source": "threat_intel",
                "confidence": 0.98,
            }
        dst_port = pkt.get("dst_port")
        if dst_port in SUSPICIOUS_DESTINATION_PORTS:
            self._stats["signature_hits"] += 1
            return {
                "attack_type": "Botnet C2",
                "severity": "CRITICAL",
                "description": f"Traffic to known malicious port {dst_port}: {SUSPICIOUS_DESTINATION_PORTS[dst_port]}",
                "source": "rule_engine",
                "confidence": 0.92,
            }
        return None

    def _check_signatures(self, pkt: dict) -> Optional[dict]:
        for sig in ATTACK_SIGNATURES:
            try:
                if sig["match"](pkt):
                    self._stats["signature_hits"] += 1
                    log.debug("Signature hit: %s", sig["name"])
                    return {
                        "attack_type": sig["attack_type"],
                        "severity": sig["severity"],
                        "description": f"{sig['name']}: {sig['description']}",
                        "source": "rule_engine",
                        "confidence": 0.88,
                    }
            except Exception:
                continue
        return None

    def _check_rates(self, pkt: dict) -> Optional[dict]:
        src = pkt.get("src_ip", "unknown")
        now = pkt.get("timestamp", time.time())

        with self._lock:
            # ── Port Scan Detection ──────────────────────────────────────────────
            dst_port = pkt.get("dst_port")
            if dst_port:
                self._port_history[src].append((now, dst_port))
                # Count unique ports in the last 10 seconds
                recent = [(t, p) for t, p in self._port_history[src] if now - t < 10]
                unique_ports = len({p for _, p in recent})
                if unique_ports >= config.PORT_SCAN_RATE_THRESHOLD:
                    self._stats["rate_alerts"] += 1
                    return {
                        "attack_type": "Port Scan",
                        "severity": "HIGH",
                        "description": f"Port scan detected: {src} probed {unique_ports} unique ports in 10s",
                        "source": "rate_engine",
                        "confidence": min(0.95, 0.55 + unique_ports / 100),
                    }

            # ── SYN Flood Detection ──────────────────────────────────────────────
            if "SYN" in pkt.get("flags", "") and "ACK" not in pkt.get("flags", ""):
                self._syn_history[src].append(now)
                # Count SYNs in the last 1 second
                syn_count = sum(1 for t in self._syn_history[src] if now - t < 1.0)
                if syn_count >= config.SYN_FLOOD_THRESHOLD:
                    self._stats["rate_alerts"] += 1
                    return {
                        "attack_type": "DoS Attack",
                        "severity": "CRITICAL",
                        "description": f"SYN flood detected: {src} sent {syn_count} SYN packets in 1s",
                        "source": "rate_engine",
                        "confidence": min(0.99, 0.70 + syn_count / 200),
                    }

        return None

    def get_stats(self) -> dict:
        return dict(self._stats)


# Singleton
threat_intel = ThreatIntelEngine()
