"""
database.py — SQLAlchemy ORM Models & Session Management
AI-Powered Network Intrusion Detection System
"""

from __future__ import annotations

import datetime
from contextlib import contextmanager
from typing import Generator, Optional

from sqlalchemy import (
    Boolean, Column, DateTime, Float, Index, Integer, String,
    Text, create_engine, event, text,
)
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from config import config

# ── Engine Setup ────────────────────────────────────────────────────────────────
engine = create_engine(
    config.DATABASE_URI,
    connect_args={"check_same_thread": False},   # SQLite in multi-thread
    pool_size=5,
    max_overflow=10,
    pool_pre_ping=True,
)

# Enable WAL mode for better concurrent read performance
@event.listens_for(engine, "connect")
def set_sqlite_pragma(dbapi_conn, _connection_record):
    cursor = dbapi_conn.cursor()
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False)


# ── Base ─────────────────────────────────────────────────────────────────────────
class Base(DeclarativeBase):
    pass


# ── Models ───────────────────────────────────────────────────────────────────────

class Alert(Base):
    """A detected intrusion event stored in the database."""

    __tablename__ = "alerts"

    id            = Column(Integer, primary_key=True, autoincrement=True)
    timestamp     = Column(DateTime, default=datetime.datetime.utcnow, nullable=False, index=True)
    src_ip        = Column(String(45), nullable=False)
    dst_ip        = Column(String(45), nullable=False)
    src_port      = Column(Integer, nullable=True)
    dst_port      = Column(Integer, nullable=True)
    protocol      = Column(String(10), nullable=False, default="TCP")
    attack_type   = Column(String(64), nullable=False)
    severity      = Column(String(16), nullable=False)       # CRITICAL / HIGH / MEDIUM / LOW
    confidence    = Column(Float, nullable=False, default=0.0)
    anomaly_score = Column(Float, nullable=True)
    packet_size   = Column(Integer, nullable=True)
    flags         = Column(String(32), nullable=True)
    description   = Column(Text, nullable=True)
    acknowledged  = Column(Boolean, default=False, nullable=False)
    resolved      = Column(Boolean, default=False, nullable=False)
    source        = Column(String(32), default="ml_engine")   # ml_engine / rule_engine / threat_intel

    __table_args__ = (
        Index("ix_alerts_severity", "severity"),
        Index("ix_alerts_src_ip", "src_ip"),
        Index("ix_alerts_timestamp_severity", "timestamp", "severity"),
    )

    def to_dict(self) -> dict:
        return {
            "id":            self.id,
            "timestamp":     self.timestamp.isoformat() if self.timestamp else None,
            "src_ip":        self.src_ip,
            "dst_ip":        self.dst_ip,
            "src_port":      self.src_port,
            "dst_port":      self.dst_port,
            "protocol":      self.protocol,
            "attack_type":   self.attack_type,
            "severity":      self.severity,
            "confidence":    round(self.confidence, 4),
            "anomaly_score": round(self.anomaly_score, 4) if self.anomaly_score else None,
            "packet_size":   self.packet_size,
            "flags":         self.flags,
            "description":   self.description,
            "acknowledged":  self.acknowledged,
            "resolved":      self.resolved,
            "source":        self.source,
        }

    def __repr__(self) -> str:
        return f"<Alert id={self.id} type={self.attack_type} severity={self.severity}>"


class NetworkEvent(Base):
    """Raw packet metadata for traffic analysis."""

    __tablename__ = "network_events"

    id          = Column(Integer, primary_key=True, autoincrement=True)
    timestamp   = Column(DateTime, default=datetime.datetime.utcnow, index=True)
    src_ip      = Column(String(45))
    dst_ip      = Column(String(45))
    src_port    = Column(Integer, nullable=True)
    dst_port    = Column(Integer, nullable=True)
    protocol    = Column(String(10))
    packet_size = Column(Integer)
    flags       = Column(String(32), nullable=True)
    ttl         = Column(Integer, nullable=True)
    is_flagged  = Column(Boolean, default=False)

    __table_args__ = (
        Index("ix_network_events_timestamp", "timestamp"),
        Index("ix_network_events_src_ip", "src_ip"),
    )

    def to_dict(self) -> dict:
        return {
            "id":          self.id,
            "timestamp":   self.timestamp.isoformat() if self.timestamp else None,
            "src_ip":      self.src_ip,
            "dst_ip":      self.dst_ip,
            "src_port":    self.src_port,
            "dst_port":    self.dst_port,
            "protocol":    self.protocol,
            "packet_size": self.packet_size,
            "flags":       self.flags,
            "ttl":         self.ttl,
            "is_flagged":  self.is_flagged,
        }


class ModelMetric(Base):
    """Historical snapshots of ML model performance."""

    __tablename__ = "model_metrics"

    id          = Column(Integer, primary_key=True, autoincrement=True)
    timestamp   = Column(DateTime, default=datetime.datetime.utcnow, index=True)
    model_name  = Column(String(64))
    accuracy    = Column(Float)
    precision   = Column(Float)
    recall      = Column(Float)
    f1_score    = Column(Float)
    auc_roc     = Column(Float, nullable=True)
    train_size  = Column(Integer, nullable=True)
    test_size   = Column(Integer, nullable=True)
    notes       = Column(Text, nullable=True)

    def to_dict(self) -> dict:
        return {
            "id":         self.id,
            "timestamp":  self.timestamp.isoformat() if self.timestamp else None,
            "model_name": self.model_name,
            "accuracy":   round(self.accuracy, 4) if self.accuracy else None,
            "precision":  round(self.precision, 4) if self.precision else None,
            "recall":     round(self.recall, 4) if self.recall else None,
            "f1_score":   round(self.f1_score, 4) if self.f1_score else None,
            "auc_roc":    round(self.auc_roc, 4) if self.auc_roc else None,
            "train_size": self.train_size,
            "test_size":  self.test_size,
        }


class SystemStat(Base):
    """Per-second bandwidth and event rate time-series."""

    __tablename__ = "system_stats"

    id             = Column(Integer, primary_key=True, autoincrement=True)
    timestamp      = Column(DateTime, default=datetime.datetime.utcnow, index=True)
    packets_sec    = Column(Float, default=0.0)
    bytes_sec      = Column(Float, default=0.0)
    alerts_sec     = Column(Float, default=0.0)
    cpu_percent    = Column(Float, nullable=True)
    memory_percent = Column(Float, nullable=True)

    def to_dict(self) -> dict:
        return {
            "timestamp":       self.timestamp.isoformat() if self.timestamp else None,
            "packets_sec":     self.packets_sec,
            "bytes_sec":       self.bytes_sec,
            "alerts_sec":      self.alerts_sec,
            "cpu_percent":     self.cpu_percent,
            "memory_percent":  self.memory_percent,
        }


# ── Session Helpers ─────────────────────────────────────────────────────────────

@contextmanager
def db_session() -> Generator[Session, None, None]:
    """Provide a transactional scope around a series of operations."""
    session = SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def init_db() -> None:
    """Create all tables if they don't yet exist."""
    Base.metadata.create_all(bind=engine)


def get_alert_counts() -> dict:
    """Return aggregate counts per severity for the dashboard KPI cards."""
    with db_session() as session:
        total = session.query(Alert).count()
        critical = session.query(Alert).filter_by(severity="CRITICAL").count()
        high = session.query(Alert).filter_by(severity="HIGH").count()
        medium = session.query(Alert).filter_by(severity="MEDIUM").count()
        low = session.query(Alert).filter_by(severity="LOW").count()
        unacked = session.query(Alert).filter_by(acknowledged=False).count()
        return {
            "total": total,
            "critical": critical,
            "high": high,
            "medium": medium,
            "low": low,
            "unacknowledged": unacked,
        }


def get_recent_alerts(limit: int = 50, severity: Optional[str] = None) -> list[dict]:
    """Return the most recent alerts as dicts."""
    with db_session() as session:
        q = session.query(Alert).order_by(Alert.timestamp.desc())
        if severity:
            q = q.filter(Alert.severity == severity.upper())
        return [a.to_dict() for a in q.limit(limit).all()]


def get_latest_model_metrics() -> Optional[dict]:
    """Return the most recently saved model metrics."""
    with db_session() as session:
        metric = (
            session.query(ModelMetric)
            .order_by(ModelMetric.timestamp.desc())
            .first()
        )
        return metric.to_dict() if metric else None


def get_daily_alert_trend(days: int = 7) -> list[dict]:
    """Return per-day alert counts for the last N days."""
    cutoff = datetime.datetime.utcnow() - datetime.timedelta(days=days)
    with db_session() as session:
        results = session.execute(
            text(
                """
                SELECT date(timestamp) as day, severity, COUNT(*) as count
                FROM alerts
                WHERE timestamp >= :cutoff
                GROUP BY day, severity
                ORDER BY day ASC
                """
            ),
            {"cutoff": cutoff.isoformat()},
        ).fetchall()
        return [{"day": r[0], "severity": r[1], "count": r[2]} for r in results]
