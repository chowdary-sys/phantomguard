"""
PhantomGuard - SEPS Fusion Engine.

Combines the three modality risk scores into one Social Engineering Probability
Score:

    SEPS = w1*T + w2*V + w3*Vi + b          (weights learned from feedback)

Three things make this more than a weighted average:

1. **Graceful degradation.** Most real scans carry only one or two modalities.
   Missing weights are renormalised over the modalities that are present rather
   than treated as zero risk, so a text-only scan is not artificially diluted.

2. **Corroboration boost.** Independent evidence is worth more than the sum of
   its parts: a phishing email *and* a cloned voice on the same incident is a
   targeted attack, not two coincidences. Agreement between modalities lifts the
   score; a single high modality against low others is damped slightly, because
   lone-modality false positives are the main source of user annoyance.

3. **Learned weights.** The weights and bias start from sensible priors and are
   refit by learning/trainer.py on user-confirmed outcomes, which is the
   feedback loop in the system design.
"""
from __future__ import annotations

import json
import os
import threading
from dataclasses import dataclass, field
from typing import Any

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEIGHTS_PATH = os.path.join(HERE, "models", "fusion_weights.json")

DEFAULT_WEIGHTS: dict[str, Any] = {
    "w_text": 0.40,
    "w_voice": 0.30,
    "w_video": 0.30,
    "bias": 0.0,
    "thresholds": {"high": 70.0, "medium": 40.0},
    "version": 1,
    "trained_on": 0,
    "source": "prior",
}


@dataclass
class FusionResult:
    seps: float
    label: str
    level: str
    confidence: float
    contributions: dict[str, float] = field(default_factory=dict)
    modalities: dict[str, float] = field(default_factory=dict)
    weights: dict[str, float] = field(default_factory=dict)
    top_indicators: list[dict] = field(default_factory=list)
    recommendation: str = ""
    explanation: str = ""

    def to_dict(self) -> dict:
        return {
            "seps": round(self.seps, 1),
            "label": self.label,
            "level": self.level,
            "confidence": round(self.confidence, 3),
            "contributions": {k: round(v, 1) for k, v in self.contributions.items()},
            "modalities": {k: round(v, 1) for k, v in self.modalities.items()},
            "weights": self.weights,
            "top_indicators": self.top_indicators,
            "recommendation": self.recommendation,
            "explanation": self.explanation,
        }


class FusionEngine:
    def __init__(self, path: str = WEIGHTS_PATH):
        self.path = path
        self._lock = threading.Lock()
        self.weights = dict(DEFAULT_WEIGHTS)
        self.load()

    # -- persistence ------------------------------------------------------
    def load(self) -> None:
        try:
            if os.path.exists(self.path):
                with open(self.path, encoding="utf-8") as fh:
                    data = json.load(fh)
                merged = dict(DEFAULT_WEIGHTS)
                merged.update(data)
                self.weights = merged
        except Exception as exc:
            print(f"[fusion] using default weights: {exc}")

    def save(self) -> None:
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        with open(self.path, "w", encoding="utf-8") as fh:
            json.dump(self.weights, fh, indent=2)

    def update_weights(self, **kw) -> None:
        with self._lock:
            self.weights.update(kw)
            self.weights["version"] = int(self.weights.get("version", 1)) + 1
            self.save()

    # -- fusion -----------------------------------------------------------
    def fuse(
        self,
        text: float | None = None,
        voice: float | None = None,
        video: float | None = None,
        indicators: list[dict] | None = None,
    ) -> FusionResult:
        w = self.weights
        present: list[tuple[str, float, float]] = []
        if text is not None:
            present.append(("text", float(text), float(w["w_text"])))
        if voice is not None:
            present.append(("voice", float(voice), float(w["w_voice"])))
        if video is not None:
            present.append(("video", float(video), float(w["w_video"])))

        if not present:
            return FusionResult(0.0, "UNKNOWN", "unknown", 0.0,
                                explanation="No modality was supplied.")

        total_w = sum(x[2] for x in present) or 1.0
        norm = {name: weight / total_w for name, _, weight in present}
        base = sum(score * norm[name] for name, score, _ in present) + float(w["bias"])

        scores = [s for _, s, _ in present]
        seps = base

        # --- corroboration / damping ------------------------------------
        if len(present) >= 2:
            hi = [s for s in scores if s >= 55]
            if len(hi) >= 2:
                # independent channels agreeing -> escalate
                boost = 6.0 + 3.0 * (len(hi) - 2)
                seps = min(100.0, seps + boost * (min(hi) / 100.0) * 2)
            elif max(scores) >= 70 and sorted(scores)[-2] < 25:
                # one channel screaming, the others clearly calm -> damp a little,
                # but never below the level where the user still gets warned
                seps = max(seps * 0.92, 45.0 if max(scores) >= 70 else seps)

        seps = max(0.0, min(100.0, seps))

        # --- confidence --------------------------------------------------
        # more modalities + more agreement between them = more confidence
        coverage = len(present) / 3.0
        if len(scores) > 1:
            spread = max(scores) - min(scores)
            agreement = max(0.0, 1.0 - spread / 100.0)
        else:
            agreement = 0.55
        decisiveness = abs(seps - 50.0) / 50.0
        confidence = 0.30 * coverage + 0.38 * agreement + 0.32 * decisiveness
        confidence = max(0.05, min(0.99, confidence))

        th = w.get("thresholds", DEFAULT_WEIGHTS["thresholds"])
        if seps >= th["high"]:
            level, label = "high", "HIGH RISK"
        elif seps >= th["medium"]:
            level, label = "medium", "SUSPICIOUS"
        else:
            level, label = "low", "LOW RISK"

        inds = sorted(indicators or [],
                      key=lambda i: {"high": 0, "medium": 1, "low": 2}.get(
                          i.get("severity", "medium"), 1))[:8]

        return FusionResult(
            seps=seps,
            label=label,
            level=level,
            confidence=confidence,
            contributions={name: score * norm[name] for name, score, _ in present},
            modalities={name: score for name, score, _ in present},
            weights={"text": round(w["w_text"], 4), "voice": round(w["w_voice"], 4),
                     "video": round(w["w_video"], 4), "bias": round(w["bias"], 4),
                     "version": w.get("version", 1), "source": w.get("source", "prior"),
                     "trained_on": w.get("trained_on", 0)},
            top_indicators=inds,
            recommendation=recommend(level, [n for n, _, _ in present]),
            explanation=explain_fusion(seps, level, present),
        )


def recommend(level: str, modalities: list[str]) -> str:
    if level == "high":
        base = ("Do not respond, do not click any link, and do not share any "
                "information. Verify the sender's identity through a channel you "
                "look up independently — never a number or link from the message "
                "itself. Report this to your IT or security team.")
        if "voice" in modalities:
            base += (" Hang up and call the person back on a number you already "
                     "have; a cloned voice cannot survive a callback.")
        if "video" in modalities:
            base += (" Ask the person on camera to turn their head fully sideways "
                     "or pass a hand across their face — most face-swap pipelines "
                     "break on extreme angles and occlusion.")
        return base
    if level == "medium":
        return ("Treat this as unverified. Confirm through a second, independent "
                "channel before acting on anything it asks for, and never enter "
                "credentials via a link it supplies.")
    return ("No strong manipulation signals were found. Stay alert to anything "
            "that asks for credentials, payment or urgency regardless of score.")


def explain_fusion(seps: float, level: str, present: list[tuple[str, float, float]]) -> str:
    names = {"text": "text", "voice": "voice", "video": "video"}
    parts = [f"{names[n]} {s:.0f}" for n, s, _ in present]
    head = f"SEPS {seps:.0f}/100 from " + " + ".join(parts) + "."
    if len(present) >= 2 and sum(1 for _, s, _ in present if s >= 55) >= 2:
        head += (" Two independent channels agree, which is a strong signal of a "
                 "coordinated, targeted attack rather than a stray false positive.")
    elif len(present) == 1:
        head += (" Only one channel was available — supplying the call audio or "
                 "video would raise confidence.")
    return head


_engine: FusionEngine | None = None


def get_engine() -> FusionEngine:
    global _engine
    if _engine is None:
        _engine = FusionEngine()
    return _engine
