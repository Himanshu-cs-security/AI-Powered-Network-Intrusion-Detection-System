"""
logger.py — Structured Logging with Rotating File Handlers
AI-Powered Network Intrusion Detection System
"""

import logging
import logging.handlers
import sys
from pathlib import Path


# ── ANSI Color Codes ────────────────────────────────────────────────────────────
RESET = "\033[0m"
BOLD = "\033[1m"

LEVEL_COLORS = {
    "DEBUG":    "\033[36m",   # Cyan
    "INFO":     "\033[32m",   # Green
    "WARNING":  "\033[33m",   # Yellow
    "ERROR":    "\033[31m",   # Red
    "CRITICAL": "\033[35m",   # Magenta
}


class ColoredFormatter(logging.Formatter):
    """Console formatter with ANSI color codes."""

    FMT = "%(asctime)s  %(levelname)-8s  %(name)-20s  %(message)s"
    DATE_FMT = "%Y-%m-%d %H:%M:%S"

    def format(self, record: logging.LogRecord) -> str:
        color = LEVEL_COLORS.get(record.levelname, RESET)
        record.levelname = f"{color}{BOLD}{record.levelname}{RESET}"
        record.name = f"\033[34m{record.name}{RESET}"
        formatted = super().format(record)
        return formatted

    def __init__(self):
        super().__init__(fmt=self.FMT, datefmt=self.DATE_FMT)


class PlainFormatter(logging.Formatter):
    """File formatter — no ANSI escapes, structured for log parsing."""

    FMT = "%(asctime)s | %(levelname)-8s | %(name)-20s | %(message)s"
    DATE_FMT = "%Y-%m-%dT%H:%M:%S"

    def __init__(self):
        super().__init__(fmt=self.FMT, datefmt=self.DATE_FMT)


def get_logger(name: str, log_dir: Path = None, level: str = "INFO") -> logging.Logger:
    """
    Return a named logger with both console (colored) and rotating-file handlers.

    Args:
        name:    Module name, e.g. 'detection_engine'
        log_dir: Directory to write .log files; defaults to ./logs/
        level:   Logging level string

    Returns:
        Configured Logger instance.
    """
    if log_dir is None:
        log_dir = Path(__file__).parent / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger(name)
    if logger.handlers:
        # Already configured — return cached logger
        return logger

    logger.setLevel(getattr(logging, level.upper(), logging.INFO))

    # ── Console Handler ────────────────────────────────────────────────────────
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(ColoredFormatter())
    console_handler.setLevel(logging.DEBUG)

    # ── Rotating File Handler ──────────────────────────────────────────────────
    log_file = log_dir / "nids.log"
    file_handler = logging.handlers.RotatingFileHandler(
        log_file, maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8"
    )
    file_handler.setFormatter(PlainFormatter())
    file_handler.setLevel(logging.DEBUG)

    # ── Alerts-Only File Handler ──────────────────────────────────────────────
    alerts_file = log_dir / "alerts.log"
    alerts_handler = logging.handlers.RotatingFileHandler(
        alerts_file, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
    )
    alerts_handler.setFormatter(PlainFormatter())
    alerts_handler.setLevel(logging.WARNING)

    logger.addHandler(console_handler)
    logger.addHandler(file_handler)
    logger.addHandler(alerts_handler)
    logger.propagate = False

    return logger


# ── Convenience factory ─────────────────────────────────────────────────────────
def get_module_logger(module_name: str) -> logging.Logger:
    """Shorthand to get a logger for any module using project defaults."""
    from config import config  # deferred to avoid circular import
    return get_logger(module_name, log_dir=config.LOGS_DIR, level=config.LOG_LEVEL)
