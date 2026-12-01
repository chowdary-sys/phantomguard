"""
PhantomGuard - video threshold calibration.

Measures forensic features over user-supplied folders of genuine media and
(optionally) known deepfakes, and reports their separation. Default thresholds
are heuristic starting points; this tool does not establish general accuracy.
Use independent labeled media representative of the deployment domain.

Usage:
    python tools/calibrate_video.py --genuine data/real_faces
    python tools/calibrate_video.py --genuine data/real --fake data/deepfakes
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from modules.video_module import (  # noqa: E402
    FaceFinder, analyze_frame, extract_frames, score_forensics,
)

FEATURES = ["face_spectral_anomaly", "noise_ratio", "sharpness_ratio",
            "color_delta", "sat_delta", "face_px"]
EXTS = ("*.jpg", "*.jpeg", "*.png", "*.webp", "*.mp4", "*.mov", "*.avi",
        "*.mkv", "*.webm")


def collect(folder: str, max_frames: int) -> tuple[dict[str, list[float]], list[float]]:
    finder = FaceFinder()
    feats: dict[str, list[float]] = {k: [] for k in FEATURES}
    scores: list[float] = []
    files: list[str] = []
    for ext in EXTS:
        files += glob.glob(os.path.join(folder, "**", ext), recursive=True)
    for path in sorted(files):
        try:
            frames, _ = extract_frames(path, max_frames)
            if not frames:
                continue
            desc = [analyze_frame(f, finder) for f in frames]
            s, _r, _st = score_forensics(desc)
        except Exception as exc:
            print(f"  skip {os.path.basename(path)}: {exc}")
            continue
        scores.append(s)
        for d in desc:
            for k in FEATURES:
                if k in d:
                    feats[k].append(float(d[k]))
        usable = sum(1 for d in desc if d.get("faces") and not d.get("too_small"))
        print(f"  {os.path.basename(path)[:40]:42} score={s:5.1f}  "
              f"usable_frames={usable}/{len(desc)}")
    return feats, scores


def summarise(name: str, feats: dict[str, list[float]], scores: list[float]) -> dict:
    print(f"\n=== {name}  ({len(scores)} files) ===")
    if scores:
        a = np.array(scores)
        print(f"  SCORE  min={a.min():5.1f}  median={np.median(a):5.1f}  max={a.max():5.1f}")
    out = {}
    for k in FEATURES:
        v = np.array(feats[k])
        if not len(v):
            print(f"  {k:24} (not measured)")
            continue
        out[k] = {"n": int(len(v)), "min": float(v.min()),
                  "p05": float(np.percentile(v, 5)), "median": float(np.median(v)),
                  "p95": float(np.percentile(v, 95)), "max": float(v.max())}
        print(f"  {k:24} n={len(v):4d}  p05={np.percentile(v,5):9.4f}  "
              f"med={np.median(v):9.4f}  p95={np.percentile(v,95):9.4f}")
    return {"scores": scores, "features": out}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--genuine", required=True)
    ap.add_argument("--fake")
    ap.add_argument("--max-frames", type=int, default=16)
    ap.add_argument("--out", default="models/video_calibration.json")
    args = ap.parse_args()

    print("Genuine:")
    g_f, g_s = collect(args.genuine, args.max_frames)
    report = {"genuine": summarise("GENUINE", g_f, g_s)}

    if args.fake:
        print("\nFake:")
        f_f, f_s = collect(args.fake, args.max_frames)
        report["fake"] = summarise("FAKE", f_f, f_s)

        print("\n=== SEPARATION ===")
        for k in FEATURES:
            g, f = np.array(g_f[k]), np.array(f_f[k])
            if not len(g) or not len(f):
                continue
            pooled = np.sqrt((g.var() + f.var()) / 2) or 1e-9
            d = abs(g.mean() - f.mean()) / pooled
            print(f"  {k:24} Cohen's d = {d:6.2f}   "
                  f"{'STRONG' if d > 1.5 else 'usable' if d > 0.8 else 'weak'}")
        if g_s and f_s:
            ga, fa = np.array(g_s), np.array(f_s)
            best, best_acc = 50.0, 0.0
            for t in np.arange(10, 95, 1.0):
                acc = ((ga < t).sum() + (fa >= t).sum()) / (len(ga) + len(fa))
                if acc > best_acc:
                    best_acc, best = acc, float(t)
            print(f"\n  Best forensic cut-off: {best:.0f}  "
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
