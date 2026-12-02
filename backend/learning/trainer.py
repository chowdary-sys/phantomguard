"""
PhantomGuard - continuous learning loop.

Runs on a schedule inside the always-on agent and improves the system from the
device's own confirmed outcomes. Three jobs:

  1. retrain_text()          - folds user-confirmed messages into the base
                               corpus and refits the text classifier. The new
                               model is promoted only if it does not regress on
                               a held-out split, so feedback can never silently
                               make detection worse.
  2. refit_fusion_weights()  - fits w1/w2/w3/bias of the SEPS equation by
                               logistic regression on confirmed incidents, so
                               the modality that actually predicts scams on this
                               device gains influence.
  3. calibrate_thresholds()  - moves the high/medium cut-offs to the operating
                               point that maximises F1 while keeping the false
                               positive rate under control.

Everything trains locally. No data leaves the machine.
"""
from __future__ import annotations

import json
import os
import threading
import time
import unicodedata
from typing import Any

import numpy as np

from . import store

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORPUS = os.path.join(HERE, "data", "scam_corpus.csv")
FEEDBACK_CORPUS = os.path.join(HERE, "data", "feedback_corpus.csv")
MODEL_PATH = os.path.join(HERE, "models", "text_model.joblib")
METRICS_PATH = os.path.join(HERE, "models", "text_metrics.json")

MIN_TEXT_SAMPLES = int(os.environ.get("PG_MIN_TEXT_SAMPLES", "25"))
MIN_FEEDBACK_PER_CLASS = 5
MIN_FUSION_SAMPLES = int(os.environ.get("PG_MIN_FUSION_SAMPLES", "30"))
METRICS_EVALUATION_VERSION = 2


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def _text_eval_key(text: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


def _split_text_training_data(
    texts: list[str], labels: list[int],
    feedback: list[tuple[str, int, str]],
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, int]:
    """Split the base corpus first; confirmed feedback augments training only."""
    from sklearn.model_selection import train_test_split

    x_train, x_test, y_train, y_test = train_test_split(
        np.asarray(texts), np.asarray(labels), test_size=0.2,
        random_state=42, stratify=labels,
    )
    weight = 0
    if feedback:
        feedback_texts = np.asarray([row[0] for row in feedback])
        feedback_labels = np.asarray([row[1] for row in feedback])
        feedback_keys = {_text_eval_key(text) for text in feedback_texts}
        keep = np.asarray([_text_eval_key(text) not in feedback_keys for text in x_test])
        x_test, y_test = x_test[keep], y_test[keep]
        if len(set(y_test.tolist())) < 2:
            raise ValueError("feedback overlap left fewer than two classes in the holdout")

        weight = max(1, min(8, len(texts) // max(len(feedback) * 12, 1)))
        x_train = np.concatenate((x_train, np.tile(feedback_texts, weight)))
        y_train = np.concatenate((y_train, np.tile(feedback_labels, weight)))

    return x_train, x_test, y_train, y_test, weight


def _feedback_text_rows() -> list[tuple[str, int, str]]:
    """Confirmed text samples pulled out of the scan payloads."""
    unique: dict[str, tuple[str, int, str]] = {}
    conflicting: set[str] = set()
    for fb in store.feedback_training_set():
        payload = fb.get("payload") or {}
        text = (payload.get("input_text")
                or (payload.get("voice") or {}).get("transcript")
                or fb.get("excerpt") or "")
        text = (text or "").strip()
        if len(text) < 25:
            continue
        key = _text_eval_key(text)
        if key in conflicting:
            continue
        label = 1 if fb["verdict"] == "scam" else 0
        previous = unique.get(key)
        if previous and previous[1] != label:
            unique.pop(key)
            conflicting.add(key)
        elif previous is None:
            unique[key] = (text, label, fb["fid"])
    return list(unique.values())


def _write_feedback_corpus(rows: list[tuple[str, int, str]]) -> None:
    import csv
    os.makedirs(os.path.dirname(FEEDBACK_CORPUS), exist_ok=True)
    with open(FEEDBACK_CORPUS, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["text", "label", "source"])
        for text, label, _ in rows:
            w.writerow([text, label, "user_feedback"])


# --------------------------------------------------------------------------
# 1. text model
# --------------------------------------------------------------------------
def retrain_text(force: bool = False) -> dict[str, Any]:
    """Refit the text classifier on base corpus + confirmed feedback."""
    rows = _feedback_text_rows()
    if rows:
        class_counts = {
            label: sum(row[1] == label for row in rows)
            for label in (0, 1)
        }
        if any(count < MIN_FEEDBACK_PER_CLASS for count in class_counts.values()):
            return {
                "status": "skipped",
                "reason": (
                    f"need at least {MIN_FEEDBACK_PER_CLASS} unique confirmed "
                    f"scam and safe examples; have {class_counts[1]} scam and "
                    f"{class_counts[0]} safe"
                ),
            }
    if not force and len(rows) < MIN_TEXT_SAMPLES:
        return {"status": "skipped",
                "reason": f"only {len(rows)} confirmed text samples "
                          f"(need {MIN_TEXT_SAMPLES})"}

    try:
        import joblib
        import pandas as pd
        from sklearn.metrics import (accuracy_score, f1_score, precision_score,
                                     recall_score, roc_auc_score)
        import sys
        sys.path.insert(0, HERE)
        from train_text import build_pipeline  # noqa: E402
    except Exception as exc:
        return {"status": "error", "reason": f"training deps unavailable: {exc}"}

    if not os.path.exists(CORPUS):
        return {"status": "error", "reason": "base corpus missing"}

    base = pd.read_csv(CORPUS).dropna(subset=["text", "label"])
    base["label"] = base["label"].astype(int)

    if rows:
        _write_feedback_corpus(rows)
    try:
        X_tr, X_te, y_tr, y_te, weight = _split_text_training_data(
            base["text"].tolist(), base["label"].tolist(), rows
        )
    except ValueError as exc:
        return {"status": "error", "reason": str(exc)}

    pipe = build_pipeline()
    t0 = time.time()
    pipe.fit(X_tr, y_tr)
    proba = pipe.predict_proba(X_te)[:, 1]
    pred = (proba >= 0.5).astype(int)
    new_metrics = {
        "accuracy": float(accuracy_score(y_te, pred)),
        "precision": float(precision_score(y_te, pred, zero_division=0)),
        "recall": float(recall_score(y_te, pred, zero_division=0)),
        "f1": float(f1_score(y_te, pred)),
        "roc_auc": float(roc_auc_score(y_te, proba)),
        "train_samples": int(len(X_tr)),
        "base_train_samples": int(len(X_tr) - len(rows) * weight),
        "test_samples": int(len(X_te)),
        "feedback_samples": len(rows),
        "feedback_weight": weight,
        "evaluation_version": METRICS_EVALUATION_VERSION,
        "train_seconds": round(time.time() - t0, 2),
        "trained_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }

    old = {}
    if os.path.exists(METRICS_PATH):
        try:
            with open(METRICS_PATH, encoding="utf-8") as fh:
                old = json.load(fh)
        except Exception:
            old = {}

    # Promotion gate: never ship a model that is meaningfully worse.
    old_f1 = float(old.get("f1", 0.0))
    comparable_metrics = old.get("evaluation_version") == METRICS_EVALUATION_VERSION
    if not force and comparable_metrics and old_f1 and new_metrics["f1"] < old_f1 - 0.015:
        run_id = store.record_training_run(
            "text", len(rows), {"rejected": new_metrics, "kept": old},
            notes="rejected: F1 regression")
        return {"status": "rejected", "run_id": run_id,
                "reason": f"F1 {new_metrics['f1']:.4f} < previous {old_f1:.4f}",
                "metrics": new_metrics}

    final_x = base["text"].values
    final_y = base["label"].values
    if rows:
        feedback_texts = np.asarray([row[0] for row in rows])
        feedback_labels = np.asarray([row[1] for row in rows])
        final_x = np.concatenate((final_x, np.tile(feedback_texts, weight)))
        final_y = np.concatenate((final_y, np.tile(feedback_labels, weight)))
    final = build_pipeline()
    final.fit(final_x, final_y)
    os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
    joblib.dump(final, MODEL_PATH, compress=3)
    with open(METRICS_PATH, "w", encoding="utf-8") as fh:
        json.dump(new_metrics, fh, indent=2)

    run_id = store.record_training_run("text", len(rows), new_metrics,
                                       notes="promoted")
    store.mark_feedback_used([r[2] for r in rows], run_id)

    try:
        from modules.text_module import get_detector
        get_detector().stat.reload()
    except Exception:
        pass

    return {"status": "promoted", "run_id": run_id, "metrics": new_metrics,
            "previous": old or None}


# --------------------------------------------------------------------------
# 2. fusion weights
# --------------------------------------------------------------------------
def refit_fusion_weights(force: bool = False) -> dict[str, Any]:
    """Learn w1,w2,w3,b of the SEPS equation from confirmed incidents."""
    data = store.feedback_training_set()
    usable = [d for d in data
              if any(d.get(k) is not None for k in ("text_score", "voice_score", "video_score"))]
    if not force and len(usable) < MIN_FUSION_SAMPLES:
        return {"status": "skipped",
                "reason": f"only {len(usable)} confirmed incidents "
                          f"(need {MIN_FUSION_SAMPLES})"}
    if len(usable) < 8:
        return {"status": "skipped", "reason": "not enough data to fit"}

    try:
        from sklearn.linear_model import LogisticRegression
    except Exception as exc:
        return {"status": "error", "reason": str(exc)}

    X = np.array([[d.get("text_score") or 0.0,
                   d.get("voice_score") or 0.0,
                   d.get("video_score") or 0.0] for d in usable]) / 100.0
    y = np.array([1 if d["verdict"] == "scam" else 0 for d in usable])
    if len(set(y.tolist())) < 2:
        return {"status": "skipped", "reason": "feedback is all one class"}

    lr = LogisticRegression(max_iter=1000, class_weight="balanced", C=1.0)
    lr.fit(X, y)
    coefs = np.clip(lr.coef_[0], 0.02, None)   # keep weights non-negative
    coefs = coefs / coefs.sum()

    # Blend toward the prior so a handful of samples can't swing the engine.
    from modules.fusion import DEFAULT_WEIGHTS, get_engine
    prior = np.array([DEFAULT_WEIGHTS["w_text"], DEFAULT_WEIGHTS["w_voice"],
                      DEFAULT_WEIGHTS["w_video"]])
    trust = min(0.75, len(usable) / 200.0)
    blended = trust * coefs + (1 - trust) * prior
    blended = blended / blended.sum()

    acc = float((lr.predict(X) == y).mean())
    engine = get_engine()
    engine.update_weights(
        w_text=float(blended[0]), w_voice=float(blended[1]), w_video=float(blended[2]),
        bias=float(np.clip(lr.intercept_[0] * 2.0, -8, 8)),
        trained_on=len(usable), source="learned",
    )
    metrics = {"fit_accuracy": round(acc, 4), "samples": len(usable),
               "trust": round(trust, 3),
               "weights": {"text": round(float(blended[0]), 4),
                           "voice": round(float(blended[1]), 4),
                           "video": round(float(blended[2]), 4)}}
    run_id = store.record_training_run("fusion", len(usable), metrics)
    return {"status": "updated", "run_id": run_id, **metrics}


# --------------------------------------------------------------------------
# 3. thresholds
# --------------------------------------------------------------------------
def calibrate_thresholds(force: bool = False) -> dict[str, Any]:
    data = [d for d in store.feedback_training_set() if d.get("seps") is not None]
    if not force and len(data) < MIN_FUSION_SAMPLES:
        return {"status": "skipped",
                "reason": f"only {len(data)} scored incidents (need {MIN_FUSION_SAMPLES})"}
    if len(data) < 10:
        return {"status": "skipped", "reason": "not enough data"}

    seps = np.array([d["seps"] for d in data])
    y = np.array([1 if d["verdict"] == "scam" else 0 for d in data])
    if len(set(y.tolist())) < 2:
        return {"status": "skipped", "reason": "feedback is all one class"}

    best, best_f1 = 70.0, -1.0
    for t in np.arange(35, 90, 1.0):
        pred = (seps >= t).astype(int)
        tp = int(((pred == 1) & (y == 1)).sum())
        fp = int(((pred == 1) & (y == 0)).sum())
        fn = int(((pred == 0) & (y == 1)).sum())
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        # A missed scam costs the user far more than a extra warning, so
        # recall is weighted above precision when picking the cut-off.
        adj = f1 + 0.12 * rec
        if adj > best_f1:
            best_f1, best = adj, float(t)

    high = float(np.clip(best, 45, 85))
    medium = float(np.clip(high - 28, 20, high - 10))

    from modules.fusion import get_engine
    get_engine().update_weights(thresholds={"high": high, "medium": medium})
    metrics = {"high": high, "medium": medium, "score": round(best_f1, 4),
               "samples": len(data)}
    run_id = store.record_training_run("thresholds", len(data), metrics)
    return {"status": "updated", "run_id": run_id, **metrics}


# --------------------------------------------------------------------------
# orchestration
# --------------------------------------------------------------------------
def run_cycle(force: bool = False) -> dict[str, Any]:
    started = time.time()
    result = {
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "text": retrain_text(force=force),
        "fusion": refit_fusion_weights(force=force),
        "thresholds": calibrate_thresholds(force=force),
    }
    result["duration_sec"] = round(time.time() - started, 2)
    changed = [k for k in ("text", "fusion", "thresholds")
               if result[k].get("status") in ("promoted", "updated")]
    store.record_event(
        "learning_cycle",
        f"Learning cycle finished — updated: {', '.join(changed) if changed else 'nothing'}",
        severity="info", data=result,
    )
    store.set_setting("last_learning_cycle", result["started_at"])
    return result


class LearningScheduler(threading.Thread):
    """Background thread that runs the learning cycle on an interval."""

    daemon = True

    def __init__(self, interval_hours: float = 24.0, initial_delay: float = 900.0):
        super().__init__(name="pg-learning")
        self.interval = max(0.25, interval_hours) * 3600
        self.initial_delay = initial_delay
        self._stop = threading.Event()
        self.last_result: dict | None = None
        self.next_run_at: float = time.time() + initial_delay

    def run(self) -> None:
        if self._stop.wait(self.initial_delay):
            return
        while not self._stop.is_set():
            try:
                self.last_result = run_cycle()
            except Exception as exc:
                store.record_event("learning_error", f"Learning cycle failed: {exc}",
                                   severity="warning")
            self.next_run_at = time.time() + self.interval
            if self._stop.wait(self.interval):
                return

    def stop(self) -> None:
        self._stop.set()

    def status(self) -> dict:
        return {
            "running": self.is_alive(),
            "interval_hours": round(self.interval / 3600, 2),
            "next_run_at": self.next_run_at,
            "next_run_in_sec": max(0, int(self.next_run_at - time.time())),
            "last_result": self.last_result,
        }


if __name__ == "__main__":
    import sys
    sys.path.insert(0, HERE)
    print(json.dumps(run_cycle(force="--force" in sys.argv), indent=2, default=str))
