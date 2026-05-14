"""
detection_engine.py — ML-Based Traffic Classification Engine
AI-Powered Network Intrusion Detection System

Uses an ensemble of:
  1. Random Forest Classifier — supervised multi-class attack labelling
  2. Isolation Forest — unsupervised anomaly detection
"""

from __future__ import annotations

import os
import pickle
import time
from pathlib import Path
from typing import Optional

import numpy as np

from config import config
from logger import get_module_logger
from utils import FEATURE_NAMES, N_FEATURES

log = get_module_logger("detection_engine")

# ── Attack Class Labels ─────────────────────────────────────────────────────────
ATTACK_LABELS = [
    "Normal",
    "DoS Attack",
    "Port Scan",
    "Brute Force",
    "Web Attack",
    "Botnet C2",
    "Data Exfiltration",
]


class DetectionEngine:
    """
    Ensemble ML detection engine.

    Decision pipeline:
      1. Scale features with persisted StandardScaler.
      2. Run RandomForest → attack label + confidence.
      3. Run IsolationForest → anomaly score.
      4. Combine via weighted voting:
           - If RF confidence ≥ threshold AND predicted ≠ "Normal" → alert
           - If IF anomaly_score < threshold (negative = anomalous) → alert
           - If both fire → severity boosted
    """

    def __init__(self):
        self.rf_model = None
        self.if_model = None
        self.scaler = None
        self.label_encoder = None
        self._model_loaded = False
        self._prediction_count = 0
        self._alert_count = 0
        self._load_time: Optional[float] = None

    # ── Model Persistence ───────────────────────────────────────────────────────

    def load_model(self) -> bool:
        """Load persisted model files from disk. Returns True on success."""
        rf_path = config.RF_MODEL_PATH
        if_path = config.IF_MODEL_PATH
        sc_path = config.SCALER_PATH
        le_path = config.LABEL_ENCODER_PATH

        missing = [p for p in [rf_path, if_path, sc_path, le_path] if not p.exists()]
        if missing:
            log.warning("Model files not found: %s. Run train_model.py first.", missing)
            return False

        try:
            with open(rf_path, "rb") as f:
                self.rf_model = pickle.load(f)
            with open(if_path, "rb") as f:
                self.if_model = pickle.load(f)
            with open(sc_path, "rb") as f:
                self.scaler = pickle.load(f)
            with open(le_path, "rb") as f:
                self.label_encoder = pickle.load(f)

            self._model_loaded = True
            self._load_time = time.time()
            log.info("✅ Detection models loaded successfully.")
            return True

        except Exception as exc:
            log.error("Failed to load models: %s", exc)
            self._model_loaded = False
            return False

    def save_model(self) -> None:
        """Persist current model objects to disk."""
        if not self._model_loaded:
            log.warning("No models in memory to save.")
            return
        config.MODELS_DIR.mkdir(parents=True, exist_ok=True)
        try:
            with open(config.RF_MODEL_PATH, "wb") as f:
                pickle.dump(self.rf_model, f)
            with open(config.IF_MODEL_PATH, "wb") as f:
                pickle.dump(self.if_model, f)
            with open(config.SCALER_PATH, "wb") as f:
                pickle.dump(self.scaler, f)
            with open(config.LABEL_ENCODER_PATH, "wb") as f:
                pickle.dump(self.label_encoder, f)
            log.info("Models saved to %s", config.MODELS_DIR)
        except Exception as exc:
            log.error("Failed to save models: %s", exc)

    # ── Prediction ──────────────────────────────────────────────────────────────

    def predict(self, features: np.ndarray) -> dict:
        """
        Run the ensemble detection pipeline on a feature vector.

        Args:
            features: numpy array of shape (N_FEATURES,)

        Returns:
            dict with keys: label, confidence, is_anomaly, anomaly_score,
                            severity, should_alert, is_loaded
        """
        self._prediction_count += 1

        result = {
            "label": "Normal",
            "confidence": 0.0,
            "is_anomaly": False,
            "anomaly_score": 0.0,
            "severity": "INFO",
            "should_alert": False,
            "is_loaded": self._model_loaded,
        }

        if not self._model_loaded:
            # Fallback: heuristic scoring when models aren't trained yet
            return self._heuristic_predict(features, result)

        if features is None or len(features) != N_FEATURES:
            log.debug("Invalid features shape: %s", features)
            return result

        try:
            X = features.reshape(1, -1)
            X_scaled = self.scaler.transform(X)

            # ── Random Forest ────────────────────────────────────────────────────
            rf_pred = self.rf_model.predict(X_scaled)[0]
            rf_proba = self.rf_model.predict_proba(X_scaled)[0]
            rf_confidence = float(np.max(rf_proba))

            try:
                label = self.label_encoder.inverse_transform([rf_pred])[0]
            except Exception:
                label = ATTACK_LABELS[rf_pred] if rf_pred < len(ATTACK_LABELS) else "Unknown"

            result["label"] = label
            result["confidence"] = rf_confidence

            # ── Isolation Forest ─────────────────────────────────────────────────
            if_score = float(self.if_model.score_samples(X_scaled)[0])
            if_pred = int(self.if_model.predict(X_scaled)[0])  # -1=anomaly, 1=normal
            is_anomaly = if_pred == -1

            result["anomaly_score"] = if_score
            result["is_anomaly"] = is_anomaly

            # ── Ensemble Decision ────────────────────────────────────────────────
            rf_fires = (label != "Normal") and (rf_confidence >= config.RF_CONFIDENCE_THRESHOLD)
            if_fires = is_anomaly and (if_score < config.IF_ANOMALY_THRESHOLD)

            if rf_fires or if_fires:
                self._alert_count += 1
                result["should_alert"] = True

                # Boost confidence when both detectors fire
                effective_confidence = rf_confidence
                if rf_fires and if_fires:
                    effective_confidence = min(1.0, rf_confidence * 1.25)
                elif if_fires and not rf_fires:
                    effective_confidence = 0.60  # anomaly without label
                    result["label"] = "Anomaly"

                result["confidence"] = effective_confidence
                result["severity"] = config.get_severity_label(effective_confidence)

        except Exception as exc:
            log.error("Prediction error: %s", exc, exc_info=True)

        return result

    def _heuristic_predict(self, features: np.ndarray, result: dict) -> dict:
        """
        Rule-of-thumb scoring used when trained models are absent.
        Checks packet_size, protocol, and port heuristics only.
        """
        from utils import SUSPICIOUS_PORTS, PROTOCOL_MAP

        # features[1] = protocol, features[2] = src_bytes/pkt_size, features[6]=urgent
        pkt_size = features[2] if len(features) > 2 else 64
        urgent = features[6] if len(features) > 6 else 0

        # Very large packets or urgent flag are suspicious
        if pkt_size > 8000 or urgent > 0:
            result["label"] = "Anomaly"
            result["confidence"] = 0.55
            result["severity"] = "MEDIUM"
            result["should_alert"] = True

        return result

    # ── Stats ───────────────────────────────────────────────────────────────────

    @property
    def model_loaded(self) -> bool:
        return self._model_loaded

    def get_stats(self) -> dict:
        return {
            "model_loaded": self._model_loaded,
            "predictions": self._prediction_count,
            "alerts_generated": self._alert_count,
            "alert_rate_pct": (
                round(self._alert_count / self._prediction_count * 100, 2)
                if self._prediction_count > 0 else 0.0
            ),
            "load_time": self._load_time,
        }


# Singleton instance shared across the app
detection_engine = DetectionEngine()
