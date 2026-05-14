"""
train_model.py — ML Model Training Script
AI-Powered Network Intrusion Detection System

Generates a synthetic labelled dataset based on NSL-KDD feature structure,
trains Random Forest + Isolation Forest, evaluates models,
prints a classification report, and persists to models/.

Usage:
    python train_model.py [--samples N] [--verbose]
"""

from __future__ import annotations

import argparse
import datetime
import pickle
import sys

import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score, classification_report,
    f1_score, precision_score, recall_score, roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler

from config import config
from database import ModelMetric, db_session, init_db
from logger import get_module_logger

log = get_module_logger("train_model")

# ── Attack Class Definitions ────────────────────────────────────────────────────
CLASSES = {
    "Normal":           {"weight": 0.55, "noise": 0.05},
    "DoS Attack":       {"weight": 0.12, "noise": 0.12},
    "Port Scan":        {"weight": 0.10, "noise": 0.10},
    "Brute Force":      {"weight": 0.08, "noise": 0.10},
    "Web Attack":       {"weight": 0.06, "noise": 0.12},
    "Botnet C2":        {"weight": 0.05, "noise": 0.08},
    "Data Exfiltration":{"weight": 0.04, "noise": 0.10},
}

# Feature centres per class (20D, matching FEATURE_NAMES order)
CLASS_CENTRES = {
    "Normal":           [0, 6, 300, 200, 0, 0, 0, 0.2, 0, 1, 0, 0, 0, 0, 0, 0.9, 0.1, 0.9, 0.1, 300],
    "DoS Attack":       [0, 6, 8000, 0, 0, 0, 1, 0.9, 0, 0, 0, 0, 0, 0, 0, 0.1, 0.9, 0.1, 0.9, 8000],
    "Port Scan":        [0, 6, 40, 0, 0, 0, 0, 0.0, 0, 0, 0, 0, 0, 0, 0, 0.05, 0.95, 0.05, 0.95, 40],
    "Brute Force":      [0, 6, 120, 80, 0, 0, 0, 0.1, 3, 0, 0, 0, 0, 0, 0, 0.8, 0.2, 0.8, 0.2, 120],
    "Web Attack":       [0, 6, 600, 400, 0, 1, 0, 0.4, 0, 1, 5, 0, 0, 0, 3, 0.7, 0.3, 0.7, 0.3, 600],
    "Botnet C2":        [60, 6, 500, 500, 0, 0, 0, 0.3, 0, 0, 0, 0, 0, 0, 0, 0.5, 0.5, 0.5, 0.5, 500],
    "Data Exfiltration":[120, 17, 4000, 100, 0, 0, 0, 0.8, 0, 1, 2, 0, 5, 0, 5, 0.2, 0.8, 0.2, 0.8, 4000],
}

SCALE_PER_FEATURE = [
    10, 1, 500, 300, 0.1, 0.2, 0.2, 0.1, 0.5, 0.3, 1, 0.1, 0.5, 0.1, 0.5,
    0.1, 0.1, 0.1, 0.1, 500,
]


def generate_dataset(n_samples: int = 20_000) -> tuple[np.ndarray, np.ndarray]:
    """
    Generate a synthetic NSL-KDD-style dataset with labelled attack traffic.

    Returns:
        X: feature matrix (n_samples, 20)
        y: label array (n_samples,) — string class names
    """
    log.info("Generating synthetic dataset: %d samples...", n_samples)

    class_names = list(CLASSES.keys())
    weights = [CLASSES[c]["weight"] for c in class_names]
    noises  = [CLASSES[c]["noise"]  for c in class_names]

    rng = np.random.default_rng(42)
    X_parts, y_parts = [], []

    for i, cls in enumerate(class_names):
        n = int(n_samples * weights[i])
        centre = np.array(CLASS_CENTRES[cls], dtype=np.float32)
        scale  = np.array(SCALE_PER_FEATURE, dtype=np.float32) * noises[i]
        X_cls  = rng.normal(loc=centre, scale=scale, size=(n, len(centre))).astype(np.float32)

        # Clip categorical / boolean features
        X_cls[:, 1]  = np.clip(np.round(X_cls[:, 1]), 0, 17)  # protocol
        X_cls[:, 4]  = np.clip(np.round(X_cls[:, 4]), 0, 1)   # land
        X_cls[:, 5]  = np.clip(np.round(X_cls[:, 5]), 0, 1)   # wrong_fragment
        X_cls[:, 6]  = np.clip(np.round(X_cls[:, 6]), 0, 1)   # urgent
        X_cls[:, 9]  = np.clip(np.round(X_cls[:, 9]), 0, 1)   # logged_in
        X_cls[:, 2]  = np.clip(X_cls[:, 2], 0, None)           # src_bytes ≥ 0
        X_cls[:, 19] = np.clip(X_cls[:, 19], 0, None)          # packet_size ≥ 0

        X_parts.append(X_cls)
        y_parts.append(np.full(n, cls))

    X = np.vstack(X_parts)
    y = np.concatenate(y_parts)

    # Shuffle
    idx = rng.permutation(len(X))
    return X[idx], y[idx]


def train(n_samples: int = 20_000, verbose: bool = True) -> dict:
    """
    Full training pipeline.

    Returns:
        metrics dict
    """
    X, y = generate_dataset(n_samples)

    # Label encode
    le = LabelEncoder()
    y_enc = le.fit_transform(y)

    # Train / test split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y_enc, test_size=0.2, random_state=42, stratify=y_enc
    )
    log.info("Train size: %d | Test size: %d", len(X_train), len(X_test))

    # Standardize
    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train)
    X_test_s  = scaler.transform(X_test)

    # ── Random Forest ────────────────────────────────────────────────────────────
    log.info("Training RandomForestClassifier...")
    rf = RandomForestClassifier(
        n_estimators=150,
        max_depth=20,
        min_samples_split=5,
        class_weight="balanced",
        n_jobs=-1,
        random_state=42,
    )
    rf.fit(X_train_s, y_train)

    y_pred = rf.predict(X_test_s)
    y_proba = rf.predict_proba(X_test_s)

    acc  = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, average="weighted", zero_division=0)
    rec  = recall_score(y_test, y_pred, average="weighted", zero_division=0)
    f1   = f1_score(y_test, y_pred, average="weighted", zero_division=0)

    try:
        from sklearn.preprocessing import label_binarize
        y_test_bin = label_binarize(y_test, classes=list(range(len(le.classes_))))
        if y_test_bin.shape[1] == len(le.classes_):
            auc = roc_auc_score(y_test_bin, y_proba, average="weighted", multi_class="ovr")
        else:
            auc = None
    except Exception:
        auc = None

    if verbose:
        print("\n" + "=" * 60)
        print("  RANDOM FOREST CLASSIFICATION REPORT")
        print("=" * 60)
        print(classification_report(y_test, y_pred, target_names=le.classes_, zero_division=0))
        print(f"  Accuracy : {acc:.4f}")
        print(f"  Precision: {prec:.4f}")
        print(f"  Recall   : {rec:.4f}")
        print(f"  F1 Score : {f1:.4f}")
        if auc:
            print(f"  AUC-ROC  : {auc:.4f}")
        print("=" * 60 + "\n")

    # ── Isolation Forest ─────────────────────────────────────────────────────────
    log.info("Training IsolationForest...")
    normal_idx = np.where(y_train == le.transform(["Normal"])[0])[0]
    X_normal = X_train_s[normal_idx]

    iso = IsolationForest(
        n_estimators=200,
        contamination=0.1,
        max_samples="auto",
        random_state=42,
        n_jobs=-1,
    )
    iso.fit(X_normal)

    # ── Persist ──────────────────────────────────────────────────────────────────
    config.MODELS_DIR.mkdir(parents=True, exist_ok=True)
    with open(config.RF_MODEL_PATH, "wb") as f:     pickle.dump(rf, f)
    with open(config.IF_MODEL_PATH, "wb") as f:     pickle.dump(iso, f)
    with open(config.SCALER_PATH, "wb") as f:       pickle.dump(scaler, f)
    with open(config.LABEL_ENCODER_PATH, "wb") as f: pickle.dump(le, f)

    log.info("✅ Models saved to %s", config.MODELS_DIR)

    # ── Store in DB ──────────────────────────────────────────────────────────────
    init_db()
    metrics = {
        "accuracy": acc, "precision": prec, "recall": rec,
        "f1_score": f1, "auc_roc": auc,
        "train_size": len(X_train), "test_size": len(X_test),
    }
    try:
        with db_session() as db:
            db.add(ModelMetric(
                model_name="RF+IF Ensemble",
                **{k: v for k, v in metrics.items() if k not in ("train_size", "test_size")},
                train_size=len(X_train),
                test_size=len(X_test),
                notes=f"Synthetic dataset, {n_samples} samples, 7 classes",
            ))
        log.info("Metrics saved to database.")
    except Exception as exc:
        log.warning("Could not save metrics to DB: %s", exc)

    return metrics


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train AI-NIDS detection models")
    parser.add_argument("--samples", type=int, default=20_000,
                        help="Number of training samples (default: 20000)")
    parser.add_argument("--verbose", action="store_true", default=True,
                        help="Print classification report")
    args = parser.parse_args()

    print(f"\n{'='*60}")
    print(f"  AI-NIDS Model Training  |  v{config.VERSION}")
    print(f"{'='*60}\n")

    start = datetime.datetime.now()
    metrics = train(n_samples=args.samples, verbose=args.verbose)
    elapsed = (datetime.datetime.now() - start).total_seconds()

    print(f"\n✅ Training complete in {elapsed:.1f}s")
    print(f"   Accuracy : {metrics['accuracy']*100:.2f}%")
    print(f"   F1 Score : {metrics['f1_score']*100:.2f}%")
    print(f"\n   Run the dashboard:  python main.py\n")
