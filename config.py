"""
config.py — Centralized Configuration Management
AI-Powered Network Intrusion Detection System
"""

import os
from dataclasses import dataclass, field
from pathlib import Path

# Load .env if python-dotenv is available
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

BASE_DIR = Path(__file__).parent.resolve()


@dataclass
class Config:
    # ── App ────────────────────────────────────────────────────────────────────
    APP_NAME: str = "NetGuard"
    VERSION: str = "3.0.0"
    SECRET_KEY: str = os.getenv("SECRET_KEY", "nids-super-secret-change-in-production")
    DEBUG: bool = os.getenv("DEBUG", "false").lower() == "true"

    # ── Server ─────────────────────────────────────────────────────────────────
    HOST: str = os.getenv("HOST", "0.0.0.0")
    PORT: int = int(os.getenv("PORT", "5000"))

    # ── Database ───────────────────────────────────────────────────────────────
    DB_PATH: Path = BASE_DIR / "nids.db"
    DATABASE_URI: str = f"sqlite:///{BASE_DIR / 'nids.db'}"

    # ── Paths ──────────────────────────────────────────────────────────────────
    MODELS_DIR: Path = BASE_DIR / "models"
    LOGS_DIR: Path = BASE_DIR / "logs"
    RF_MODEL_PATH: Path = BASE_DIR / "models" / "rf_classifier.pkl"
    IF_MODEL_PATH: Path = BASE_DIR / "models" / "if_anomaly.pkl"
    SCALER_PATH: Path = BASE_DIR / "models" / "scaler.pkl"
    LABEL_ENCODER_PATH: Path = BASE_DIR / "models" / "label_encoder.pkl"

    # ── Network ────────────────────────────────────────────────────────────────
    CAPTURE_INTERFACE: str = os.getenv("CAPTURE_INTERFACE", "")  # empty = auto-detect
    CAPTURE_FILTER: str = os.getenv("CAPTURE_FILTER", "ip")
    CAPTURE_TIMEOUT: int = 1  # seconds per sniff() batch

    # ── Detection Thresholds ───────────────────────────────────────────────────
    RF_CONFIDENCE_THRESHOLD: float = float(os.getenv("RF_CONF_THRESHOLD", "0.65"))
    IF_ANOMALY_THRESHOLD: float = float(os.getenv("IF_ANOMALY_THRESHOLD", "-0.1"))  # contamination boundary
    PORT_SCAN_RATE_THRESHOLD: int = int(os.getenv("PORT_SCAN_THRESHOLD", "20"))  # unique ports/10s
    SYN_FLOOD_THRESHOLD: int = int(os.getenv("SYN_FLOOD_THRESHOLD", "100"))  # syns/sec

    # ── Severity Score Thresholds ──────────────────────────────────────────────
    SEVERITY_CRITICAL: float = 0.90
    SEVERITY_HIGH: float = 0.75
    SEVERITY_MEDIUM: float = 0.55
    SEVERITY_LOW: float = 0.35

    # ── Sessions / Auth ────────────────────────────────────────────────────────
    ADMIN_USERNAME: str = os.getenv("ADMIN_USERNAME", "admin")
    ADMIN_PASSWORD: str = os.getenv("ADMIN_PASSWORD", "admin123")

    # ── Logging ────────────────────────────────────────────────────────────────
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")
    LOG_MAX_BYTES: int = 10 * 1024 * 1024  # 10 MB
    LOG_BACKUP_COUNT: int = 5

    # ── Demo / Simulation ──────────────────────────────────────────────────────
    DEMO_MODE: bool = os.getenv("DEMO_MODE", "true").lower() == "true"
    DEMO_PACKET_RATE: float = float(os.getenv("DEMO_PACKET_RATE", "5.0"))  # packets/sec simulated

    def __post_init__(self):
        """Ensure required directories exist."""
        self.MODELS_DIR.mkdir(parents=True, exist_ok=True)
        self.LOGS_DIR.mkdir(parents=True, exist_ok=True)

    def get_severity_label(self, confidence: float) -> str:
        """Map confidence score to severity label."""
        if confidence >= self.SEVERITY_CRITICAL:
            return "CRITICAL"
        elif confidence >= self.SEVERITY_HIGH:
            return "HIGH"
        elif confidence >= self.SEVERITY_MEDIUM:
            return "MEDIUM"
        elif confidence >= self.SEVERITY_LOW:
            return "LOW"
        return "INFO"

    def get_severity_color(self, severity: str) -> str:
        colors = {
            "CRITICAL": "#ff4757",
            "HIGH": "#ff6b35",
            "MEDIUM": "#ffa502",
            "LOW": "#2ed573",
            "INFO": "#1e90ff",
        }
        return colors.get(severity, "#a4b0be")


# Singleton config instance
config = Config()
