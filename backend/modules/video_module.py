"""
PhantomGuard - Layer 3: Video Detection (FaceForge Shield).

Detects deepfake and morphed video in meeting recordings and shared clips.

Two engines, blended:

  A. Neural  - a per-frame image deepfake classifier (HuggingFace ViT/EfficientNet
     family). Frames are sampled across the clip, the face crop is classified,
     and the per-frame probabilities are aggregated.
  B. Forensic - classical manipulation forensics that need no model download:
       * GAN spectral fingerprint  - generators leave periodic peaks in the
         azimuthally-averaged FFT of the face crop
       * blending-boundary detection - swapped faces have a different noise
         and sharpness profile from the frame they were pasted into
       * temporal flicker - identity/texture instability between consecutive
         frames, the classic giveaway of frame-by-frame generation
       * colour-statistics mismatch between the face and the neck/background
       * eye-region and blink irregularity
       * block/compression discontinuity along the face boundary

Aggregation matters: a deepfake rarely fails on every frame, so the verdict
uses the upper-quantile of frame scores rather than the mean, which is how the
suspicious-frame percentage in the dashboard is derived.
"""
from __future__ import annotations

import math
import os
from dataclasses import dataclass, field
from typing import Any

import numpy as np

FRAME_MODEL = os.environ.get("PG_VIDEO_MODEL", "prithivMLmods/Deep-Fake-Detector-v2-Model")
MAX_FRAMES = int(os.environ.get("PG_VIDEO_MAX_FRAMES", "32"))


# --------------------------------------------------------------------------
# Frame extraction
# --------------------------------------------------------------------------
def extract_frames(path: str, max_frames: int = MAX_FRAMES) -> tuple[list[np.ndarray], dict]:
    """Uniformly sample frames as RGB uint8 arrays. Also works on a still image."""
    meta: dict[str, Any] = {"source": "unknown"}
    try:
        import cv2
    except ImportError:
        return _pil_frames(path, meta)

    ext = os.path.splitext(path)[1].lower()
    if ext in {".jpg", ".jpeg", ".png", ".bmp", ".webp", ".tif", ".tiff"}:
        img = cv2.imread(path)
        if img is None:
            return [], meta
        meta.update(source="image", total_frames=1, fps=0.0, duration=0.0,
                    width=img.shape[1], height=img.shape[0])
        return [cv2.cvtColor(img, cv2.COLOR_BGR2RGB)], meta

    cap = cv2.VideoCapture(path)
    if not cap.isOpened():
        return [], meta
    total = int(cap.get(cv2.CAP_PROP_FRAME_COUNT) or 0)
    fps = float(cap.get(cv2.CAP_PROP_FPS) or 0.0)
    meta.update(
        source="video", total_frames=total, fps=round(fps, 2),
        duration=round(total / fps, 2) if fps > 0 else 0.0,
        width=int(cap.get(cv2.CAP_PROP_FRAME_WIDTH) or 0),
        height=int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT) or 0),
    )

    frames: list[np.ndarray] = []
    if total > 0:
        idxs = np.unique(np.linspace(0, max(total - 1, 0), min(max_frames, total)).astype(int))
        for i in idxs:
            cap.set(cv2.CAP_PROP_POS_FRAMES, int(i))
            ok, frame = cap.read()
            if ok and frame is not None:
                frames.append(cv2.cvtColor(frame, cv2.COLOR_BGR2RGB))
    else:  # stream without a frame count
        i = 0
        while len(frames) < max_frames:
            ok, frame = cap.read()
            if not ok:
                break
            if i % 5 == 0:
                frames.append(cv2.cvtColor(frame, cv2.COLOR_BGR2RGB))
            i += 1
        meta["total_frames"] = i
    cap.release()
    meta["frames_analyzed"] = len(frames)
    return frames, meta


def _pil_frames(path: str, meta: dict) -> tuple[list[np.ndarray], dict]:
    try:
        from PIL import Image
        img = Image.open(path).convert("RGB")
        meta.update(source="image", total_frames=1, frames_analyzed=1,
                    width=img.width, height=img.height, fps=0.0, duration=0.0)
        return [np.array(img)], meta
    except Exception:
        return [], meta


# --------------------------------------------------------------------------
# Face detection
# --------------------------------------------------------------------------
class FaceFinder:
    def __init__(self):
        self._cascade = None
        self._eye = None
        self._dnn = None
        self._error: str | None = None
        self._init()

    def _init(self):
        try:
            import cv2
            classifier = getattr(cv2, "CascadeClassifier", None)
            if not callable(classifier):
                self._error = (
                    "This OpenCV build has no CascadeClassifier; install "
                    "opencv-python-headless>=4.8,<5."
                )
                return
            base = getattr(getattr(cv2, "data", None), "haarcascades", "")
            fc = os.path.join(base, "haarcascade_frontalface_default.xml")
            ec = os.path.join(base, "haarcascade_eye.xml")
            if os.path.exists(fc):
                self._cascade = classifier(fc)
                if self._cascade.empty():
                    self._cascade = None
                    self._error = f"Could not load face cascade: {fc}"
            else:
                self._error = "OpenCV's frontal-face cascade file is missing."
            if os.path.exists(ec):
                self._eye = classifier(ec)
        except Exception as exc:
            self._error = f"Face detector initialization failed: {exc}"

    def detect(self, rgb: np.ndarray) -> list[tuple[int, int, int, int]]:
        if self._cascade is None:
            return []
        try:
            import cv2
            gray = cv2.cvtColor(rgb, cv2.COLOR_RGB2GRAY)
            gray = cv2.equalizeHist(gray)
            faces = self._cascade.detectMultiScale(
                gray, scaleFactor=1.15, minNeighbors=5,
                minSize=(max(40, rgb.shape[0] // 14), max(40, rgb.shape[0] // 14)),
            )
            return [tuple(int(v) for v in f) for f in faces]
        except Exception as exc:
            self._error = f"Face detection failed: {exc}"
            return []

    def eyes_in(self, rgb: np.ndarray, box: tuple[int, int, int, int]) -> int:
        if self._eye is None:
            return -1
        try:
            import cv2
            x, y, w, h = box
            roi = cv2.cvtColor(rgb[y:y + int(h * 0.62), x:x + w], cv2.COLOR_RGB2GRAY)
            if roi.size == 0:
                return -1
            return len(self._eye.detectMultiScale(roi, 1.1, 4))
        except Exception:
            return -1


# --------------------------------------------------------------------------
# Forensic feature extraction
# --------------------------------------------------------------------------
def _gray(rgb: np.ndarray) -> np.ndarray:
    return (0.299 * rgb[..., 0] + 0.587 * rgb[..., 1] + 0.114 * rgb[..., 2]).astype(np.float32)


MIN_SPECTRAL_PX = 96   # below this a crop is too small for a stable spectrum
MIN_NOISE_PX = 48


def radial_spectrum(gray: np.ndarray, bins: int = 48) -> np.ndarray:
    """Azimuthally averaged log power spectrum - GAN upsampling leaves
    periodic ridges here that natural images do not have."""
    g = gray - gray.mean()
    n = min(g.shape[0], g.shape[1])
    if n < 32:
        return np.zeros(bins)
    g = g[:n, :n] * np.outer(np.hanning(n), np.hanning(n))
    f = np.fft.fftshift(np.abs(np.fft.fft2(g)))
    p = np.log1p(f)
    c = n // 2
    yy, xx = np.mgrid[:n, :n]
    r = np.sqrt((yy - c) ** 2 + (xx - c) ** 2).astype(np.int32)
    rmax = c
    prof = np.array([p[(r == i)].mean() if (r == i).any() else 0.0 for i in range(1, rmax)])
    if len(prof) < bins:
        return np.pad(prof, (0, bins - len(prof)))
    idx = np.linspace(0, len(prof) - 1, bins).astype(int)
    return prof[idx]


def spectral_anomaly(prof: np.ndarray) -> float:
    """How far the high-frequency tail departs from the smooth 1/f decay a
    camera image follows. Higher = more synthetic."""
    if len(prof) < 16 or prof.max() <= 0:
        return 0.0
    x = np.arange(1, len(prof) + 1, dtype=np.float64)
    tail = slice(len(prof) // 3, None)
    try:
        coef = np.polyfit(np.log(x[tail]), prof[tail], 1)
        fit = np.polyval(coef, np.log(x[tail]))
        resid = prof[tail] - fit
        return float(np.std(resid) / (np.std(prof[tail]) + 1e-9))
    except Exception:
        return 0.0


def laplacian_var(gray: np.ndarray) -> float:
    if gray.shape[0] < 5 or gray.shape[1] < 5:
        return 0.0
    k = np.array([[0, 1, 0], [1, -4, 1], [0, 1, 0]], dtype=np.float32)
    h, w = gray.shape
    out = np.zeros((h - 2, w - 2), dtype=np.float32)
    for dy in range(3):
        for dx in range(3):
            if k[dy, dx]:
                out += k[dy, dx] * gray[dy:h - 2 + dy, dx:w - 2 + dx]
    return float(out.var())


def noise_level(gray: np.ndarray) -> float:
    """Median-absolute-deviation of the high-pass residual = sensor noise."""
    if gray.size < 64:
        return 0.0
    hp = gray[1:-1, 1:-1] - 0.25 * (gray[:-2, 1:-1] + gray[2:, 1:-1] +
                                    gray[1:-1, :-2] + gray[1:-1, 2:])
    return float(np.median(np.abs(hp - np.median(hp))) * 1.4826)


def analyze_frame(rgb: np.ndarray, finder: FaceFinder) -> dict:
    """Per-frame forensic descriptor."""
    out: dict[str, Any] = {"faces": 0}
    boxes = finder.detect(rgb)
    out["faces"] = len(boxes)
    if not boxes:
        g = _gray(rgb)
        out["frame_spectral_anomaly"] = spectral_anomaly(radial_spectrum(g))
        return out

    box = max(boxes, key=lambda b: b[2] * b[3])
    x, y, w, h = box
    out["face_box"] = [x, y, w, h]
    out["face_area_ratio"] = float(w * h) / float(rgb.shape[0] * rgb.shape[1])

    face = rgb[y:y + h, x:x + w]
    if face.size == 0:
        return out

    fg = _gray(face)
    out["face_px"] = int(min(h, w))
    # A small face crop produces an unstable spectrum and a meaningless noise
    # estimate — reporting those as "clean" or "anomalous" would be a lie, so
    # the feature is simply omitted and the scorer skips that rule.
    if min(h, w) >= MIN_SPECTRAL_PX:
        out["face_spectral_anomaly"] = spectral_anomaly(radial_spectrum(fg))
    if min(h, w) >= MIN_NOISE_PX:
        out["face_sharpness"] = laplacian_var(fg)
        out["face_noise"] = noise_level(fg)
    else:
        out["too_small"] = True
        return out

    # Background strips around the face. The swap boundary shows up as a
    # mismatch in sensor noise between the two regions — but only if both are
    # measured the same way, on 2-D patches with the same high-pass estimator.
    pad = int(0.35 * max(w, h))
    fx0, fy0 = max(0, x - pad), max(0, y - pad)
    fx1, fy1 = min(rgb.shape[1], x + w + pad), min(rgb.shape[0], y + h + pad)

    strips = [
        rgb[fy0:y, fx0:fx1],            # above
        rgb[y + h:fy1, fx0:fx1],        # below
        rgb[y:y + h, fx0:x],            # left
        rgb[y:y + h, x + w:fx1],        # right
    ]
    strips = [s for s in strips if s.shape[0] >= 8 and s.shape[1] >= 8]
    if strips:
        noises = [noise_level(_gray(s)) for s in strips]
        noises = [n for n in noises if n > 1e-6]
        if noises:
            out["bg_noise"] = float(np.median(noises))
            out["noise_ratio"] = (out["face_noise"] + 1e-6) / (out["bg_noise"] + 1e-6)
        sharps = [laplacian_var(_gray(s)) for s in strips]
        if any(s > 1e-6 for s in sharps):
            out["bg_sharpness"] = float(np.median(sharps))
            out["sharpness_ratio"] = (out["face_sharpness"] + 1e-6) / \
                                     (out["bg_sharpness"] + 1e-6)
        bg_px = np.concatenate([s.reshape(-1, 3) for s in strips]).astype(np.float32)
        fr = face.reshape(-1, 3).astype(np.float32)
        out["color_delta"] = float(np.abs(fr.mean(axis=0) - bg_px.mean(axis=0)).mean())
        out["sat_delta"] = float(abs(fr.std(axis=1).mean() - bg_px.std(axis=1).mean()))

    # eye region
    eyes = finder.eyes_in(rgb, box)
    if eyes >= 0:
        out["eyes_detected"] = eyes

    # face histogram signature for temporal comparison
    small = face[::max(1, h // 32), ::max(1, w // 32)][:32, :32]
    if small.size:
        out["_sig"] = np.histogram(_gray(small), bins=24, range=(0, 255))[0].astype(np.float32)
        out["_sig"] /= out["_sig"].sum() + 1e-9
    return out


def score_forensics(frames: list[dict]) -> tuple[float, list[dict], dict]:
    """Aggregate per-frame descriptors into a 0-100 manipulation likelihood.

    Thresholds are heuristic starting points, not a validated accuracy claim.
    Run tools/calibrate_video.py on independently labelled media from the target
    environment before relying on them. Two safeguards are applied:

      * every rule is skipped when its feature is missing, and features are
        omitted for face crops too small to measure reliably — a small face is
        "not assessable", never "clean".
      * the strongest separators are the *ratios* between the face and the
        frame around it (noise, sharpness), because a generated face is
        rendered independently of the camera that captured the rest.
    """
    score, reasons = 0.0, []
    stats: dict[str, Any] = {}
    faces = [f for f in frames if f.get("faces", 0) > 0]
    withface = [f for f in faces if not f.get("too_small")]
    small = [f for f in faces if f.get("too_small")]

    def add(points: float, name: str, detail: str, severity: str = "medium"):
        nonlocal score
        score += points
        reasons.append({"name": name, "detail": detail, "severity": severity})

    if not withface:
        anoms = [f["frame_spectral_anomaly"] for f in frames if "frame_spectral_anomaly" in f]
        if anoms:
            m = float(np.mean(anoms))
            stats["frame_spectral_anomaly"] = round(m, 4)
            if m > 0.42:
                add(30, "Synthetic image statistics",
                    f"Frequency-domain residual {m:.3f} is well outside the reference "
                    "range. This signal alone does not prove manipulation.", "high")
            elif m > 0.30:
                add(15, "Unusual image statistics",
                    f"Frequency-domain residual {m:.3f} is above the reference range.")
        if small:
            reasons.append({
                "name": "Face too small to analyse",
                "detail": f"A face was found in {len(small)} frame(s) but at "
                          f"{small[0].get('face_px', 0)}px it is below the "
                          f"{MIN_NOISE_PX}px minimum for reliable forensics. "
                          "Supply a higher-resolution clip for a confident verdict.",
                "severity": "low"})
        else:
            reasons.append({
                "name": "No face detected",
                "detail": "No face was found, so face-swap forensics could not run. "
                          "The score reflects whole-frame analysis only.",
                "severity": "low"})
        return min(score, 100.0), reasons, stats

    # Reference band: 0.09 - 0.15 on crops >= 96px; validate per camera/domain.
    sa = np.array([f["face_spectral_anomaly"] for f in withface
                   if "face_spectral_anomaly" in f])
    if len(sa):
        stats["face_spectral_anomaly_mean"] = round(float(sa.mean()), 4)
        if sa.mean() > 0.38:
            add(28, "GAN spectral fingerprint",
                f"The face region's frequency profile is {sa.mean():.3f}, above the "
                "reference band (0.09-0.15). Treat this as a review signal, not proof "
                "of manipulation.", "high")
        elif sa.mean() > 0.26:
            add(14, "Irregular facial frequency profile",
                f"Face-region frequency residual {sa.mean():.3f} is above the "
                "reference band (0.09-0.15).")

    # Reference band: 0.57 - 0.95.
    nr = np.array([f["noise_ratio"] for f in withface if "noise_ratio" in f])
    if len(nr):
        m = float(np.median(nr))
        stats["noise_ratio_mean"] = round(m, 3)
        if m < 0.32 or m > 2.6:
            add(24, "Blending boundary detected",
                f"Sensor noise inside the face is {m:.2f}× the surrounding frame "
                "(reference captures are typically near 0.6-1.4×). Camera and codec "
                "differences can also change this ratio.", "high")
        elif m < 0.48 or m > 1.9:
            add(11, "Noise profile mismatch",
                f"Face/background noise ratio {m:.2f} sits outside the reference band.")

    # Reference band: 0.83 - 1.07.
    sr = np.array([f["sharpness_ratio"] for f in withface if "sharpness_ratio" in f])
    if len(sr):
        m = float(np.median(sr))
        stats["sharpness_ratio_mean"] = round(m, 3)
        if m < 0.25 or m > 4.5:
            add(22, "Detail level mismatch at face boundary",
                f"The face carries {m:.2f}× the fine detail of the frame around it "
                "(reference captures are typically near 0.8-1.1×). Generated faces are rendered "
                "at a different effective resolution from the footage they sit in.",
                "high")
        elif m < 0.45 or m > 2.6:
            add(10, "Face sharpness differs from surroundings",
                f"Face/background detail ratio {m:.2f} is outside the reference band.")

    # Reference band: 8 - 27 (a bright shirt or background moves this a lot,
    # so it is only meaningful at the extremes)
    cd = np.array([f["color_delta"] for f in withface if "color_delta" in f])
    if len(cd):
        stats["color_delta_mean"] = round(float(cd.mean()), 2)
        if cd.mean() > 60:
            add(14, "Lighting / colour mismatch",
                f"Mean colour difference of {cd.mean():.0f} levels between the face and "
                "its surroundings — far beyond the reference band of 8-30 — suggests the "
                "face was rendered under different lighting.", "high")
        elif cd.mean() > 42:
            add(7, "Mild colour mismatch",
                f"Face/background colour difference {cd.mean():.0f} levels is elevated.")

    sig = [f["_sig"] for f in withface if "_sig" in f]
    if len(sig) >= 4:
        d = [float(np.abs(sig[i] - sig[i - 1]).sum()) for i in range(1, len(sig))]
        flick = float(np.mean(d))
        stats["temporal_flicker"] = round(flick, 4)
        if flick > 0.36:
            add(22, "Temporal identity flicker",
                f"Facial texture changes by {flick:.2f} between sampled frames — "
                "generated video is rebuilt per frame and cannot hold identity stable.",
                "high")
        elif flick > 0.24:
            add(10, "Elevated frame-to-frame instability",
                f"Facial texture drift of {flick:.2f} between frames.")

    sh = np.array([f["face_sharpness"] for f in withface if "face_sharpness" in f])
    if len(sh) > 3:
        cv = float(sh.std() / (sh.mean() + 1e-6))
        stats["sharpness_cv"] = round(cv, 3)
        if cv > 0.85:
            add(12, "Unstable facial detail",
                f"Face sharpness varies by {cv*100:.0f}% across frames, typical of "
                "per-frame re-synthesis.")

    # Sparse sampling across a long clip will miss blinks in genuine footage
    # too, so an absent blink is reported as a weak note rather than evidence.
    eyes = [f["eyes_detected"] for f in withface if "eyes_detected" in f]
    if len(eyes) >= 10:
        absent = sum(1 for e in eyes if e == 0) / len(eyes)
        stats["eye_absent_ratio"] = round(absent, 3)
        if absent > 0.6:
            add(8, "Unstable eye region",
                f"Eyes could not be resolved in {absent*100:.0f}% of frames — "
                "the eye region is a common failure point for face-swap models.")

    counts = [f.get("faces", 0) for f in frames]
    if len(set(counts)) > 2 and max(counts) - min(counts) >= 2:
        add(8, "Inconsistent face count",
            f"Number of detected faces swings between {min(counts)} and {max(counts)} "
            "across the clip.")

    stats["frames_with_face"] = len(withface)
    return min(score, 100.0), reasons, stats


# --------------------------------------------------------------------------
# Neural engine
# --------------------------------------------------------------------------
class _FrameModel:
    def __init__(self, name: str = FRAME_MODEL):
        self.name = name
        self._pipe = None
        self._tried = False
        self.error: str | None = None

    def _load(self):
        if self._tried:
            return
        self._tried = True
        if not self.name:
            self.error = "disabled"
            return
        try:
            from transformers import pipeline  # type: ignore
            self._pipe = pipeline("image-classification", model=self.name)
            print(f"[video] neural engine loaded: {self.name}")
        except Exception as exc:
            self.error = str(exc).split("\n")[0][:160]

    @property
    def available(self) -> bool:
        self._load()
        return self._pipe is not None

    def predict_many(self, crops: list[np.ndarray]) -> list[float] | None:
        self._load()
        if self._pipe is None or not crops:
            return None
        try:
            from PIL import Image
            imgs = [Image.fromarray(c) for c in crops]
            results = self._pipe(imgs)
            if isinstance(results, dict):
                results = [results]
            if results and isinstance(results[0], dict):
                results = [results]
            fake_keys = {"fake", "deepfake", "ai", "artificial", "generated",
                         "label_1", "synthetic", "manipulated", "spoof"}
            out = []
            for row in results:
                val = None
                for r in row:
                    key = str(r["label"]).strip().lower().replace("-", "_").replace(" ", "_")
                    if key in fake_keys or key.startswith("fake"):
                        val = float(r["score"])
                        break
                if val is None:
                    top = max(row, key=lambda r: r["score"])
                    key = str(top["label"]).strip().lower()
                    val = 1.0 - float(top["score"]) if key.startswith(("real", "genuine", "human", "original")) else float(top["score"])
                out.append(val)
            return out
        except Exception as exc:
            self.error = str(exc)[:160]
            return None


# --------------------------------------------------------------------------
# Detector
# --------------------------------------------------------------------------
@dataclass
class VideoResult:
    risk_score: float
    label: str
    indicators: list[dict] = field(default_factory=list)
    stats: dict = field(default_factory=dict)
    meta: dict = field(default_factory=dict)
    engines: dict[str, Any] = field(default_factory=dict)
    frame_scores: list[float] = field(default_factory=list)
    thumbnails: list[str] = field(default_factory=list)
    explanation: str = ""

    def to_dict(self) -> dict:
        return {
            "risk_score": round(self.risk_score, 1),
            "label": self.label,
            "indicators": self.indicators,
            "stats": self.stats,
            "meta": self.meta,
            "engines": self.engines,
            "frame_scores": [round(s, 1) for s in self.frame_scores],
            "thumbnails": self.thumbnails,
            "explanation": self.explanation,
        }


class VideoDetector:
    MODALITY = "video"

    def __init__(self):
        self.finder = FaceFinder()
        self.neural = _FrameModel()

    def analyze(self, path: str, max_frames: int = MAX_FRAMES,
                thumbnails: int = 6) -> VideoResult:
        from .text_module import risk_label

        frames, meta = extract_frames(path, max_frames)
        if not frames:
            return VideoResult(0.0, "UNKNOWN",
                               explanation="No readable frames — the file may be corrupt "
                                           "or in an unsupported format.")

        descriptors = [analyze_frame(f, self.finder) for f in frames]
        forensic_score, reasons, stats = score_forensics(descriptors)

        crops: list[np.ndarray] = []
        for frame, d in zip(frames, descriptors):
            if "face_box" in d:
                x, y, w, h = d["face_box"]
                pad = int(0.18 * max(w, h))
                crops.append(frame[max(0, y - pad):y + h + pad,
                                   max(0, x - pad):x + w + pad])
            else:
                crops.append(frame)

        neural_scores = self.neural.predict_many(crops)
        engines: dict[str, Any] = {
            "forensic": {
                "available": True, "score": round(forensic_score, 1),
                "artefacts_found": len(reasons),
                "face_detector_available": self.finder._cascade is not None,
                "note": self.finder._error,
            },
            "neural": {"available": neural_scores is not None, "model": self.neural.name,
                       "note": self.neural.error if neural_scores is None else None},
        }

        frame_scores: list[float] = []
        if neural_scores:
            arr = np.array(neural_scores) * 100
            # upper quantile, not mean: a fake need only fail on some frames
            agg = float(0.6 * np.percentile(arr, 80) + 0.4 * arr.mean())
            engines["neural"]["score"] = round(agg, 1)
            engines["neural"]["frames_scored"] = len(arr)
            score = 0.65 * agg + 0.35 * forensic_score
            frame_scores = [float(v) for v in arr]
            susp = int((arr >= 50).sum())
            stats["suspicious_frames"] = susp
            stats["suspicious_frame_pct"] = round(100.0 * susp / len(arr), 1)
        else:
            score = forensic_score
            per = []
            for d in descriptors:
                v = 0.0
                if "face_spectral_anomaly" in d:
                    v += min(60, d["face_spectral_anomaly"] * 130)
                if "noise_ratio" in d:
                    v += min(40, abs(math.log(max(d["noise_ratio"], 1e-3))) * 45)
                per.append(min(100.0, v))
            frame_scores = per
            if per:
                susp = sum(1 for v in per if v >= 50)
                stats["suspicious_frames"] = susp
                stats["suspicious_frame_pct"] = round(100.0 * susp / len(per), 1)

        meta["frames_analyzed"] = len(frames)
        score = max(0.0, min(100.0, score))

        return VideoResult(
            risk_score=score,
            label=risk_label(score),
            indicators=reasons,
            stats=stats,
            meta=meta,
            engines=engines,
            frame_scores=frame_scores,
            thumbnails=make_thumbnails(frames, descriptors, thumbnails),
            explanation=explain_video(score, reasons, stats),
        )

    def status(self) -> dict:
        return {
            "forensic": {
                "loaded": self.finder._cascade is not None,
                "face_detector": self.finder._cascade is not None,
                "note": self.finder._error,
            },
            "neural": {"loaded": self.neural.available, "model": self.neural.name,
                       "note": self.neural.error},
        }


def make_thumbnails(frames: list[np.ndarray], descriptors: list[dict],
                    count: int = 6, width: int = 190) -> list[str]:
    """Base64 JPEG strip with the detected face boxed, for the UI."""
    import base64
    import io
    try:
        from PIL import Image, ImageDraw
    except ImportError:
        return []
    out = []
    if not frames:
        return out
    idxs = np.unique(np.linspace(0, len(frames) - 1, min(count, len(frames))).astype(int))
    for i in idxs:
        try:
            img = Image.fromarray(frames[i])
            d = descriptors[i]
            if "face_box" in d:
                x, y, w, h = d["face_box"]
                ImageDraw.Draw(img).rectangle([x, y, x + w, y + h],
                                              outline=(0, 255, 160), width=max(2, img.width // 260))
            ratio = width / img.width
            img = img.resize((width, max(1, int(img.height * ratio))))
            buf = io.BytesIO()
            img.save(buf, format="JPEG", quality=72)
            out.append("data:image/jpeg;base64," +
                       base64.b64encode(buf.getvalue()).decode())
        except Exception:
            continue
    return out


def explain_video(score: float, reasons: list[dict], stats: dict) -> str:
    if score >= 70:
        head = "This footage shows strong evidence of deepfake or facial manipulation."
    elif score >= 40:
        head = "This footage shows some manipulation artefacts and should not be trusted on its own."
    else:
        head = "This footage looks consistent with an authentic recording."
    pct = stats.get("suspicious_frame_pct")
    if pct is not None:
        head += f" {pct}% of sampled frames scored as suspicious."
    if reasons:
        head += " Key signals: " + "; ".join(r["name"] for r in reasons[:3]) + "."
    return head


_detector: VideoDetector | None = None


def get_detector() -> VideoDetector:
    global _detector
    if _detector is None:
        _detector = VideoDetector()
    return _detector
