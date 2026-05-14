"""
utils.py — Feature Extraction & Helper Utilities
AI-Powered Network Intrusion Detection System
"""

from __future__ import annotations

import random
import socket
import struct
import time
from typing import Optional

import numpy as np

# ── Protocol Mapping ────────────────────────────────────────────────────────────
PROTOCOL_MAP = {1: "ICMP", 6: "TCP", 17: "UDP", 0: "OTHER"}
PROTOCOL_NUM = {"ICMP": 1, "TCP": 6, "UDP": 17, "OTHER": 0}

# ── Common Attack Port Mapping ──────────────────────────────────────────────────
SUSPICIOUS_PORTS = {
    22: "SSH Bruteforce",
    23: "Telnet",
    25: "SMTP Spam",
    445: "SMB Exploit",
    3389: "RDP Attack",
    4444: "Metasploit Shell",
    8080: "HTTP Proxy",
    6667: "IRC Botnet C2",
    1433: "MSSQL Attack",
    3306: "MySQL Attack",
}

# ── Feature Names (for ML model training) ──────────────────────────────────────
FEATURE_NAMES = [
    "duration",
    "protocol_type",
    "src_bytes",
    "dst_bytes",
    "land",
    "wrong_fragment",
    "urgent",
    "hot",
    "num_failed_logins",
    "logged_in",
    "num_compromised",
    "num_root",
    "num_file_creations",
    "num_shells",
    "num_access_files",
    "same_srv_rate",
    "diff_srv_rate",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "packet_size",
]

N_FEATURES = len(FEATURE_NAMES)


def extract_features_from_packet(packet) -> Optional[np.ndarray]:
    """
    Extract a fixed-size feature vector from a Scapy packet.

    Returns:
        numpy array of shape (N_FEATURES,) or None if extraction fails.
    """
    try:
        from scapy.layers.inet import IP, TCP, UDP, ICMP

        if not packet.haslayer(IP):
            return None

        ip_layer = packet[IP]
        proto_num = {6: 6, 17: 17, 1: 1}.get(ip_layer.proto, 0)
        pkt_size = len(packet)
        ttl = ip_layer.ttl

        src_port = dst_port = flags_val = 0
        urgent = 0

        if packet.haslayer(TCP):
            tcp = packet[TCP]
            src_port = tcp.sport
            dst_port = tcp.dport
            urgent = int(tcp.urgptr > 0)
            try:
                flags_val = int(tcp.flags)
            except Exception:
                flags_val = 0

        elif packet.haslayer(UDP):
            udp = packet[UDP]
            src_port = udp.sport
            dst_port = udp.dport

        # Heuristic-derived pseudo-features
        land = 1 if ip_layer.src == ip_layer.dst else 0
        wrong_fragment = 1 if ip_layer.frag > 0 else 0
        same_srv_rate = 1.0 if dst_port < 1024 else 0.0
        diff_srv_rate = 1.0 - same_srv_rate
        logged_in = 0
        hot = max(0, min(1, (pkt_size / 1500.0)))

        features = np.array([
            0.0,                    # duration (unknown per-packet)
            float(proto_num),
            float(pkt_size),        # src_bytes (approx)
            0.0,                    # dst_bytes unknown
            float(land),
            float(wrong_fragment),
            float(urgent),
            float(hot),
            0.0,                    # num_failed_logins
            float(logged_in),
            0.0,                    # num_compromised
            0.0,                    # num_root
            0.0,                    # num_file_creations
            0.0,                    # num_shells
            0.0,                    # num_access_files
            same_srv_rate,
            diff_srv_rate,
            same_srv_rate,          # dst_host_same_srv_rate
            diff_srv_rate,          # dst_host_diff_srv_rate
            float(pkt_size),
        ], dtype=np.float32)

        return features

    except Exception:
        return None


def extract_features_from_dict(pkt_dict: dict) -> np.ndarray:
    """
    Extract a feature vector from a plain dictionary (used in demo/simulation mode).
    """
    proto = PROTOCOL_NUM.get(pkt_dict.get("protocol", "TCP"), 6)
    pkt_size = pkt_dict.get("packet_size", 64)
    dst_port = pkt_dict.get("dst_port", 80)
    same_srv = 1.0 if dst_port < 1024 else 0.0
    diff_srv = 1.0 - same_srv

    return np.array([
        pkt_dict.get("duration", 0.0),
        float(proto),
        float(pkt_size),
        0.0, 0.0, 0.0,
        float(pkt_dict.get("urgent", 0)),
        float(pkt_size / 1500.0),
        0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0,
        same_srv, diff_srv, same_srv, diff_srv,
        float(pkt_size),
    ], dtype=np.float32)


def flags_to_str(flags_int: int) -> str:
    """Convert TCP flags integer to human-readable string."""
    flag_map = {
        0x01: "FIN", 0x02: "SYN", 0x04: "RST",
        0x08: "PSH", 0x10: "ACK", 0x20: "URG",
    }
    parts = [label for bit, label in flag_map.items() if flags_int & bit]
    return "|".join(parts) if parts else "NONE"


def is_private_ip(ip: str) -> bool:
    """Return True if IP is RFC1918 private."""
    private_ranges = [
        ("10.0.0.0", "10.255.255.255"),
        ("172.16.0.0", "172.31.255.255"),
        ("192.168.0.0", "192.168.255.255"),
        ("127.0.0.0", "127.255.255.255"),
    ]
    try:
        ip_int = struct.unpack("!I", socket.inet_aton(ip))[0]
        for start_str, end_str in private_ranges:
            start = struct.unpack("!I", socket.inet_aton(start_str))[0]
            end = struct.unpack("!I", socket.inet_aton(end_str))[0]
            if start <= ip_int <= end:
                return True
    except Exception:
        pass
    return False


def generate_simulated_packet() -> dict:
    """
    Generate a synthetic packet dictionary for demo mode.
    Simulates realistic traffic with ~15% attack rate.
    """
    is_attack = random.random() < 0.15

    protocols = ["TCP", "UDP", "ICMP"]
    proto = random.choice(protocols)

    if is_attack:
        attack_patterns = [
            {"src_ip": f"192.168.1.{random.randint(1,254)}", "dst_ip": "10.0.0.1",
             "src_port": random.randint(1024, 65535), "dst_port": 22,
             "protocol": "TCP", "packet_size": random.randint(40, 1500),
             "flags": "SYN", "ttl": 64},
            {"src_ip": f"10.10.{random.randint(1,50)}.{random.randint(1,254)}",
             "dst_ip": "192.168.0.1",
             "src_port": random.randint(1024, 65535), "dst_port": 445,
             "protocol": "TCP", "packet_size": random.randint(1024, 8192),
             "flags": "SYN|PSH", "ttl": 128},
            {"src_ip": f"203.{random.randint(1,250)}.{random.randint(1,254)}.{random.randint(1,254)}",
             "dst_ip": "10.0.0.1",
             "src_port": random.randint(1024, 65535), "dst_port": 53,
             "protocol": "UDP", "packet_size": random.randint(512, 4096),
             "flags": "", "ttl": 58},
        ]
        pkt = random.choice(attack_patterns)
        pkt["is_attack"] = True
    else:
        common_ports = [80, 443, 53, 8080, 8443, 3000, 5432]
        pkt = {
            "src_ip": f"192.168.{random.randint(1,10)}.{random.randint(1,254)}",
            "dst_ip": f"10.0.{random.randint(0,10)}.{random.randint(1,254)}",
            "src_port": random.randint(1024, 65535),
            "dst_port": random.choice(common_ports),
            "protocol": proto,
            "packet_size": random.randint(40, 1500),
            "flags": random.choice(["ACK", "SYN|ACK", "PSH|ACK", "FIN|ACK"]),
            "ttl": random.choice([64, 128]),
            "is_attack": False,
        }

    pkt["timestamp"] = time.time()
    return pkt


def format_bytes(num_bytes: float) -> str:
    """Human-readable byte size."""
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if num_bytes < 1024.0:
            return f"{num_bytes:3.1f} {unit}"
        num_bytes /= 1024.0
    return f"{num_bytes:.1f} PB"
