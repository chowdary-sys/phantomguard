"""
PhantomGuard - Text Detection Layer trainer.

Trains the baseline scam classifier on the real-world corpus produced by
backend/data/prepare_dataset.py (real phishing emails + Enron legitimate mail +
SMS Spam Collection).

This is the always-available engine. When transformers + the fine-tuned BERT
checkpoint are present the runtime blends this model with BERT; when they are
not (offline / CPU-only machine) this model carries the text layer on its own.

Usage:
    python train_text.py                 # train + evaluate + save
    python train_text.py --no-save       # evaluate only
"""
from __future__ import annotations

import argparse
import json
import os
import time

import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.svm import LinearSVC

HERE = os.path.dirname(os.path.abspath(__file__))
CORPUS = os.path.join(HERE, "data", "scam_corpus.csv")
MODEL_DIR = os.path.join(HERE, "models")
MODEL_PATH = os.path.join(MODEL_DIR, "text_model.joblib")
METRICS_PATH = os.path.join(MODEL_DIR, "text_metrics.json")

RANDOM_STATE = 42
EVALUATION_VERSION = 2


def build_pipeline() -> Pipeline:
    """Word + character n-grams, which catches both scam phrasing and obfuscation
    tricks like 'v1agra' / 'acc0unt' that word features miss."""
    features = FeatureUnion(
        [
            (
                "word",
                TfidfVectorizer(
                    analyzer="word",
                    ngram_range=(1, 2),
                    min_df=2,
                    max_df=0.9,
                    sublinear_tf=True,
                    strip_accents="unicode",
                    lowercase=True,
                    max_features=120_000,
                ),
            ),
            (
                "char",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    min_df=3,
                    sublinear_tf=True,
                    lowercase=True,
                    max_features=120_000,
                ),
            ),
        ]
    )
    # LinearSVC separates high-dimensional sparse text best; the calibration
    # wrapper turns its margin into the probability the SEPS engine needs.
    clf = CalibratedClassifierCV(
        LinearSVC(C=1.0, class_weight="balanced", random_state=RANDOM_STATE),
        method="sigmoid",
        cv=5,
    )
    return Pipeline([("features", features), ("clf", clf)])


def load_corpus(path: str) -> pd.DataFrame:
    if not os.path.exists(path):
        raise SystemExit(
            f"Corpus not found at {path}\nRun:  python data/prepare_dataset.py"
        )
    df = pd.read_csv(path)
    df = df.dropna(subset=["text", "label"])
    df["label"] = df["label"].astype(int)
    return df


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-save", action="store_true")
    ap.add_argument("--test-size", type=float, default=0.2)
    args = ap.parse_args()

    df = load_corpus(CORPUS)
    print(f"corpus: {len(df)} samples  (scam={int(df.label.sum())}, "
          f"benign={int((1 - df.label).sum())})")
    print(df.groupby(["source", "label"]).size().to_string())

    X_train, X_test, y_train, y_test = train_test_split(
        df["text"].values,
        df["label"].values,
        test_size=args.test_size,
        random_state=RANDOM_STATE,
        stratify=df["label"].values,
    )

    pipe = build_pipeline()
    t0 = time.time()
    pipe.fit(X_train, y_train)
    train_secs = time.time() - t0

    proba = pipe.predict_proba(X_test)[:, 1]
    pred = (proba >= 0.5).astype(int)

    metrics = {
        "accuracy": float(accuracy_score(y_test, pred)),
        "precision": float(precision_score(y_test, pred)),
        "recall": float(recall_score(y_test, pred)),
        "f1": float(f1_score(y_test, pred)),
        "roc_auc": float(roc_auc_score(y_test, proba)),
        "train_samples": int(len(X_train)),
        "base_train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "evaluation_version": EVALUATION_VERSION,
        "train_seconds": round(train_secs, 2),
        "trained_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }

    print("\n--- Text Detection Layer -------------------------------")
    for k in ("accuracy", "precision", "recall", "f1", "roc_auc"):
        print(f"{k:>10}: {metrics[k]:.4f}")
    print(f"{'train time':>10}: {train_secs:.1f}s")
    print("\nconfusion matrix [[TN FP][FN TP]]:")
    print(confusion_matrix(y_test, pred))
    print()
    print(classification_report(y_test, pred, target_names=["benign", "scam"]))

    if not args.no_save:
        import joblib

        os.makedirs(MODEL_DIR, exist_ok=True)
        # Refit on the full corpus so the shipped model sees every sample.
        final = build_pipeline()
        final.fit(df["text"].values, df["label"].values)
        joblib.dump(final, MODEL_PATH, compress=3)
        with open(METRICS_PATH, "w", encoding="utf-8") as fh:
            json.dump(metrics, fh, indent=2)
        size_mb = os.path.getsize(MODEL_PATH) / 1e6
        print(f"saved: {MODEL_PATH} ({size_mb:.1f} MB)")
        print(f"saved: {METRICS_PATH}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
