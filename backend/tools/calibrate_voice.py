"""
PhantomGuard - voice threshold calibration.

Measures acoustic features over user-supplied folders of genuine recordings and
(optionally) synthetic ones, and prints their separation. The default thresholds
are heuristic starting points; this tool does not establish general accuracy.
Use independent labeled recordings representative of the deployment domain.

Usage:
    python tools/calibrate_voice.py --genuine data/genuine_audio
    python tools/calibrate_voice.py --genuine data/genuine --synthetic data/tts
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from modules.voice_module import acoustic_features, load_audio, score_acoustic  # noqa: E402

FEATURES = ["hf_flatness_mean", "jitter", "f0_cv", "spectral_flux",
            "centroid_std", "shimmer", "silence_floor_db",
            "hf_energy_ratio", "rolloff95_mean"]
EXTS = ("*.wav", "*.mp3", "*.flac", "*.m4a", "*.ogg", "*.opus")


def collect(folder: str) -> tuple[dict[str, list[float]], list[float]]:
    feats: dict[str, list[float]] = {k: [] for k in FEATURES}
    scores: list[float] = []
    files: list[str] = []
    for ext in EXTS:
        files += glob.glob(os.path.join(folder, "**", ext), recursive=True)
    for path in sorted(files):
        try:
            y, sr = load_audio(path)
            f = acoustic_features(y, sr)
            s, _ = score_acoustic(f)
        except Exception as exc:
            print(f"  skip {os.path.basename(path)}: {exc}")
            continue
        scores.append(s)
        for k in FEATURES:
            if k in f:
                feats[k].append(f[k])
        print(f"  {os.path.basename(path)[:40]:42} score={s:5.1f}")
    return feats, scores


def summarise(name: str, feats: dict[str, list[float]], scores: list[float]) -> dict:
    print(f"\n=== {name}  ({len(scores)} files) ===")
    if scores:
        arr = np.array(scores)
        print(f"  SCORE   min={arr.min():5.1f}  median={np.median(arr):5.1f}  "
              f"max={arr.max():5.1f}  mean={arr.mean():5.1f}")
    out = {}
    for k in FEATURES:
        v = np.array(feats[k])
        if not len(v):
            continue
        out[k] = {"min": float(v.min()), "p05": float(np.percentile(v, 5)),
                  "median": float(np.median(v)), "p95": float(np.percentile(v, 95)),
                  "max": float(v.max())}
        print(f"  {k:20} min={v.min():10.4f}  med={np.median(v):10.4f}  "
              f"max={v.max():10.4f}")
    return {"score": {"values": scores}, "features": out}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--genuine", required=True, help="folder of real recordings")
    ap.add_argument("--synthetic", help="folder of TTS / cloned recordings")
    ap.add_argument("--out", default="models/voice_calibration.json")
    args = ap.parse_args()

    print("Genuine:")
    g_feats, g_scores = collect(args.genuine)
    report = {"genuine": summarise("GENUINE", g_feats, g_scores)}

    if args.synthetic:
        print("\nSynthetic:")
        s_feats, s_scores = collect(args.synthetic)
        report["synthetic"] = summarise("SYNTHETIC", s_feats, s_scores)

        print("\n=== SEPARATION ===")
        for k in FEATURES:
            g, s = np.array(g_feats[k]), np.array(s_feats[k])
            if not len(g) or not len(s):
                continue
            pooled = np.sqrt((g.var() + s.var()) / 2) or 1e-9
            d = abs(g.mean() - s.mean()) / pooled
            verdict = "STRONG" if d > 1.5 else "usable" if d > 0.8 else "weak"
            print(f"  {k:20} Cohen's d = {d:6.2f}   {verdict}")
        if g_scores and s_scores:
            ga, sa = np.array(g_scores), np.array(s_scores)
            best, best_acc = 50.0, 0.0
            for t in np.arange(10, 95, 1.0):
                acc = ((ga < t).sum() + (sa >= t).sum()) / (len(ga) + len(sa))
                if acc > best_acc:
                    best_acc, best = acc, float(t)
            print(f"\n  Best acoustic cut-off: {best:.0f}  "
                  f"(accuracy {best_acc*100:.1f}% on this material)")
            report["best_threshold"] = {"value": best, "accuracy": best_acc}

    out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       args.out)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    print(f"\nwritten: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
