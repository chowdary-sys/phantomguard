"""
PhantomGuard - Layer 2: Voice Detection (DeepVoice Analyzer).

Detects synthetic / cloned speech in call recordings and voice notes.

Two engines, blended:

  A. Neural  - a wav2vec2-based anti-spoofing classifier (HuggingFace). This is
     the accurate engine and matches the wav2vec 2.0 design in the proposal.
  B. Acoustic forensics - hand-built DSP features that expose the artefacts
     vocoders leave behind, and which work with zero downloads:
       * spectral flatness in the 4-8 kHz band (neural vocoders over-smooth it)
       * harmonic-to-noise ratio and jitter/shimmer (synthetic speech is too
         regular - real vocal folds are never that stable)
       * high-frequency roll-off cliff (many TTS models band-limit at 8 kHz)
       * silence-segment noise floor (TTS silence is unnaturally clean)
       * pitch-contour variance (cloned speech is flatter than human prosody)

Also transcribes when Whisper is available so the *content* of the call can be
run through the text layer - a real vishing call is caught by what it asks for
as much as by how it sounds.
"""
from __future__ import annotations

import os
import subprocess
import tempfile
import wave
from dataclasses import dataclass, field
from typing import Any

import numpy as np

SPOOF_MODEL = os.environ.get("PG_VOICE_MODEL", "MelodyMachine/Deepfake-audio-detection-V2")
WHISPER_MODEL = os.environ.get("PG_WHISPER_MODEL", "tiny")
TARGET_SR = 16000
MAX_SECONDS = 60


# --------------------------------------------------------------------------
# Audio loading
# --------------------------------------------------------------------------
def _ffmpeg_decode(path: str, sr: int = TARGET_SR) -> tuple[np.ndarray, int] | None:
    """Decode anything ffmpeg understands to mono float32."""
    exe = None
    for cand in ("ffmpeg", "avconv"):
        try:
            subprocess.run([cand, "-version"], capture_output=True, timeout=10)
            exe = cand
            break
        except Exception:
            continue
    if exe is None:
        return None
    tmp = tempfile.NamedTemporaryFile(suffix=".wav", delete=False)
    tmp.close()
    try:
        subprocess.run(
            [exe, "-y", "-i", path, "-ac", "1", "-ar", str(sr), "-vn",
             "-loglevel", "error", tmp.name],
            check=True, capture_output=True, timeout=180,
        )
        with wave.open(tmp.name, "rb") as wf:
            frames = wf.readframes(wf.getnframes())
            data = np.frombuffer(frames, dtype=np.int16).astype(np.float32) / 32768.0
            return data, wf.getframerate()
    except Exception:
        return None
    finally:
        try:
            os.unlink(tmp.name)
        except OSError:
            pass


def load_audio(path: str, sr: int = TARGET_SR) -> tuple[np.ndarray, int]:
    """librosa -> soundfile -> ffmpeg -> stdlib wave, first one that works."""
    try:
        import librosa
        y, out_sr = librosa.load(path, sr=sr, mono=True)
        return y.astype(np.float32), out_sr
    except Exception:
        pass
    try:
        import soundfile as sf
        y, file_sr = sf.read(path, dtype="float32", always_2d=False)
        if y.ndim > 1:
            y = y.mean(axis=1)
        return y.astype(np.float32), file_sr
    except Exception:
        pass
    got = _ffmpeg_decode(path, sr)
    if got is not None:
        return got
    with wave.open(path, "rb") as wf:
        frames = wf.readframes(wf.getnframes())
        width = wf.getsampwidth()
        dtype = {1: np.int8, 2: np.int16, 4: np.int32}.get(width, np.int16)
        y = np.frombuffer(frames, dtype=dtype).astype(np.float32)
        y /= float(np.iinfo(dtype).max)
        if wf.getnchannels() > 1:
            y = y.reshape(-1, wf.getnchannels()).mean(axis=1)
        return y, wf.getframerate()


# --------------------------------------------------------------------------
# DSP helpers (numpy only - no hard dependency on librosa)
# --------------------------------------------------------------------------
def _frames(y: np.ndarray, n: int, hop: int) -> np.ndarray:
    if len(y) < n:
        y = np.pad(y, (0, n - len(y)))
    count = 1 + (len(y) - n) // hop
    idx = np.arange(n)[None, :] + hop * np.arange(count)[:, None]
    return y[idx]


def _stft_mag(y: np.ndarray, n_fft: int = 1024, hop: int = 256) -> np.ndarray:
    fr = _frames(y, n_fft, hop) * np.hanning(n_fft)[None, :]
    return np.abs(np.fft.rfft(fr, axis=1))


def _autocorr_f0(frame: np.ndarray, sr: int,
                 fmin: float = 60.0, fmax: float = 400.0) -> float:
    frame = frame - frame.mean()
    if np.max(np.abs(frame)) < 1e-4:
        return 0.0
    ac = np.correlate(frame, frame, mode="full")[len(frame) - 1:]
    lo, hi = int(sr / fmax), min(int(sr / fmin), len(ac) - 1)
    if hi <= lo:
        return 0.0
    peak = int(np.argmax(ac[lo:hi])) + lo
    if ac[0] <= 0 or ac[peak] / ac[0] < 0.3:
        return 0.0
    return float(sr / peak)


def acoustic_features(y: np.ndarray, sr: int) -> dict[str, float]:
    """The vocoder-artefact feature set."""
    out: dict[str, float] = {}
    if len(y) < sr // 4:
        return out

    mag = _stft_mag(y) + 1e-10
    freqs = np.fft.rfftfreq(1024, 1.0 / sr)
    power = mag ** 2
    frame_energy = power.sum(axis=1)
    voiced = frame_energy > np.percentile(frame_energy, 45)
    if voiced.sum() < 4:
        voiced = np.ones_like(voiced, dtype=bool)

    # 1. spectral flatness (geometric/arithmetic mean) in the 4-8 kHz band
    band = (freqs >= 4000) & (freqs <= min(8000, sr / 2 - 1))
    if band.sum() > 4:
        b = power[voiced][:, band]
        flat = np.exp(np.log(b + 1e-12).mean(axis=1)) / (b.mean(axis=1) + 1e-12)
        out["hf_flatness_mean"] = float(flat.mean())
        out["hf_flatness_std"] = float(flat.std())

    # 2. spectral centroid + roll-off
    cent = (power[voiced] * freqs[None, :]).sum(axis=1) / power[voiced].sum(axis=1)
    out["centroid_mean"] = float(cent.mean())
    out["centroid_std"] = float(cent.std())
    csum = np.cumsum(power[voiced], axis=1)
    csum /= csum[:, -1:] + 1e-12
    roll = freqs[np.argmax(csum >= 0.95, axis=1)]
    out["rolloff95_mean"] = float(roll.mean())
    out["rolloff95_std"] = float(roll.std())

    # 3. energy above 7 kHz relative to total - TTS band-limiting signature
    hi = freqs >= 7000
    if hi.sum() > 2:
        out["hf_energy_ratio"] = float(
            power[voiced][:, hi].sum() / (power[voiced].sum() + 1e-12)
        )

    # 4. pitch track -> jitter + prosody variance
    fr = _frames(y, 1024, 256)
    f0 = np.array([_autocorr_f0(f, sr) for f in fr[: min(len(fr), 400)]])
    vf0 = f0[f0 > 0]
    if len(vf0) > 8:
        out["f0_mean"] = float(vf0.mean())
        out["f0_std"] = float(vf0.std())
        out["f0_cv"] = float(vf0.std() / (vf0.mean() + 1e-9))
        d = np.abs(np.diff(vf0))
        out["jitter"] = float(d.mean() / (vf0.mean() + 1e-9))
        out["voiced_ratio"] = float(len(vf0) / max(len(f0), 1))

    # 5. shimmer - cycle-to-cycle amplitude variation
    rms = np.sqrt((fr ** 2).mean(axis=1)) + 1e-10
    loud = rms > np.percentile(rms, 50)
    if loud.sum() > 8:
        lr = rms[loud]
        out["shimmer"] = float(np.abs(np.diff(lr)).mean() / (lr.mean() + 1e-9))
        out["rms_cv"] = float(lr.std() / (lr.mean() + 1e-9))

    # 6. silence noise floor - real rooms are never digitally silent
    quiet = rms <= np.percentile(rms, 15)
    if quiet.sum() > 4:
        out["silence_floor_db"] = float(20 * np.log10(rms[quiet].mean() + 1e-10))

    # 7. spectral flux - synthetic speech transitions more smoothly
    if mag.shape[0] > 2:
        norm = mag / (mag.sum(axis=1, keepdims=True) + 1e-12)
        out["spectral_flux"] = float(np.abs(np.diff(norm, axis=0)).sum(axis=1).mean())

    out["duration_sec"] = float(len(y) / sr)
    out["sample_rate"] = float(sr)
    return out


def score_acoustic(f: dict[str, float]) -> tuple[float, list[dict]]:
    """Turn the feature set into a 0-100 synthetic-speech likelihood plus
    human-readable reasons.

    Thresholds are calibrated against measured genuine speech rather than
    guessed — see tools/calibrate_voice.py, which prints the genuine-speech
    range for every feature below. Two lessons from that calibration are baked
    in here:

      * Narrowband audio is NOT evidence of synthesis. Genuine 16 kHz speech
        carries ~0.04% of its energy above 7 kHz and rolls off at ~1.5 kHz, so
        absolute bandwidth rules fire on every phone call. They are gated
        behind a wideband sample rate and weighted low.
      * The reliable discriminators are *regularity* measures — jitter, pitch
        variation, timbral variation and spectral flux. Real vocal folds and a
        real room are noisy; vocoders are not.
    """
    score, reasons = 0.0, []
    wideband = f.get("sample_rate", 0) >= 32000

    def add(points: float, name: str, detail: str, severity: str = "medium"):
        nonlocal score
        score += points
        reasons.append({"name": name, "detail": detail, "severity": severity})

    # --- primary discriminators (validated separation) -------------------
    # genuine range measured: 0.03 - 0.24
    fl = f.get("hf_flatness_mean")
    if fl is not None:
        if fl > 0.45:
            add(24, "Over-smoothed high band",
                f"4-8 kHz spectral flatness is {fl:.2f}; genuine speech measures "
                "0.03-0.24 here. Neural vocoders flatten this band far beyond "
                "what a human vocal tract produces.", "high")
        elif fl > 0.33:
            add(12, "Elevated high-band flatness",
                f"4-8 kHz spectral flatness is {fl:.2f}, above the genuine range "
                "(0.03-0.24).")

    # genuine range measured: 0.046 - 0.086
    j = f.get("jitter")
    if j is not None:
        if j < 0.015:
            add(22, "Unnaturally stable pitch",
                f"Pitch jitter is only {j*100:.2f}%; genuine speech measures "
                "4.6-8.6%. Human vocal folds are never this regular — cloned "
                "voices are.", "high")
        elif j < 0.028:
            add(10, "Low pitch jitter",
                f"Pitch jitter {j*100:.2f}% sits below the genuine range (4.6-8.6%).")

    # genuine range measured: 0.21 - 0.45
    cv = f.get("f0_cv")
    if cv is not None:
        if cv < 0.10:
            add(15, "Flat prosody",
                f"Pitch varies by only {cv:.3f} of its mean; genuine speech "
                "measures 0.21-0.45. Monotone delivery typical of synthesis.", "high")
        elif cv < 0.16:
            add(7, "Reduced prosodic variation",
                f"Pitch variation coefficient {cv:.3f} is below the genuine range.")

    # genuine range measured: 0.23 - 0.50
    fx = f.get("spectral_flux")
    if fx is not None:
        if fx < 0.12:
            add(16, "Over-smooth spectral transitions",
                f"Spectral flux {fx:.3f} against a genuine range of 0.23-0.50 — "
                "generated speech glides between phonemes instead of articulating "
                "them.", "high")
        elif fx < 0.19:
            add(7, "Soft phoneme transitions",
                f"Spectral flux {fx:.3f} is below the genuine range.")

    # genuine range measured: 88 - 467 Hz
    cs = f.get("centroid_std")
    if cs is not None:
        if cs < 50:
            add(13, "Static timbre",
                f"Spectral centroid moves by only {cs:.0f} Hz across the clip; "
                "genuine speech moves 88-467 Hz.", "high")
        elif cs < 85:
            add(6, "Low timbral variation",
                f"Spectral centroid varies by {cs:.0f} Hz, below the genuine range.")

    # genuine range measured: 0.063 - 0.149
    sh = f.get("shimmer")
    if sh is not None:
        if sh < 0.030:
            add(12, "Unnaturally stable amplitude",
                f"Amplitude shimmer is {sh*100:.1f}%; genuine speech measures "
                "6.3-14.9%.", "high")
        elif sh < 0.050:
            add(6, "Low amplitude shimmer",
                f"Amplitude shimmer {sh*100:.1f}% is below the genuine range.")

    # --- secondary signals ----------------------------------------------
    sf_ = f.get("silence_floor_db")
    if sf_ is not None and sf_ < -70:
        add(12, "Digitally clean silence",
            f"Noise floor in silent segments is {sf_:.1f} dB — a real microphone "
            "in a real room always leaves more than this.")

    # Bandwidth rules only make sense on wideband captures, and even then they
    # are weak: a low-bitrate codec produces the same signature.
    if wideband:
        hr = f.get("hf_energy_ratio")
        roll = f.get("rolloff95_mean")
        if hr is not None and hr < 0.0008:
            add(8, "Missing high-frequency detail",
                f"Only {hr*100:.3f}% of energy sits above 7 kHz despite a "
                f"{f.get('sample_rate', 0)/1000:.0f} kHz capture.")
        if roll is not None and roll < 5000:
            add(7, "Bandwidth ceiling below capture rate",
                f"95% roll-off sits at {roll:.0f} Hz in a "
                f"{f.get('sample_rate', 0)/1000:.0f} kHz recording — the content "
                "was synthesised or resampled from a narrower source.")

    return min(score, 100.0), reasons


# --------------------------------------------------------------------------
# Neural engine
# --------------------------------------------------------------------------
class _SpoofModel:
    def __init__(self, name: str = SPOOF_MODEL):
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
            self._pipe = pipeline("audio-classification", model=self.name)
            print(f"[voice] neural engine loaded: {self.name}")
        except Exception as exc:
            self.error = str(exc).split("\n")[0][:160]

    @property
    def available(self) -> bool:
        self._load()
        return self._pipe is not None

    def predict(self, y: np.ndarray, sr: int) -> float | None:
        self._load()
        if self._pipe is None:
            return None
        try:
            out = self._pipe({"array": y.astype(np.float32), "sampling_rate": sr})
            fake_keys = {"fake", "spoof", "deepfake", "synthetic", "label_1",
                         "generated", "ai", "tts"}
            for row in out:
                if str(row["label"]).strip().lower().replace("-", "_") in fake_keys:
                    return float(row["score"])
            top = max(out, key=lambda r: r["score"])
            real_keys = {"real", "bonafide", "genuine", "human", "label_0", "original"}
            if str(top["label"]).strip().lower().replace("-", "_") in real_keys:
                return 1.0 - float(top["score"])
            return float(top["score"])
        except Exception as exc:
            self.error = str(exc)[:160]
            return None


class _Transcriber:
    def __init__(self, size: str = WHISPER_MODEL):
        self.size = size
        self._model = None
        self._tried = False
        self.error: str | None = None

    def _load(self):
        if self._tried:
            return
        self._tried = True
        if not self.size:
            return
        try:
            from faster_whisper import WhisperModel  # type: ignore
            self._model = WhisperModel(self.size, device="cpu", compute_type="int8")
            self._kind = "faster"
            print(f"[voice] transcriber loaded: faster-whisper/{self.size}")
            return
        except Exception as exc:
            self.error = str(exc).split("\n")[0][:120]
        try:
            import whisper  # type: ignore
            self._model = whisper.load_model(self.size)
            self._kind = "openai"
            print(f"[voice] transcriber loaded: whisper/{self.size}")
        except Exception as exc:
            self.error = str(exc).split("\n")[0][:120]

    def transcribe(self, path: str) -> str | None:
        self._load()
        if self._model is None:
            return None
        try:
            if self._kind == "faster":
                segments, _ = self._model.transcribe(path, beam_size=1)
                return " ".join(s.text for s in segments).strip()
            return str(self._model.transcribe(path).get("text", "")).strip()
        except Exception:
            return None


# --------------------------------------------------------------------------
# Detector
# --------------------------------------------------------------------------
@dataclass
class VoiceResult:
    risk_score: float
    label: str
    indicators: list[dict] = field(default_factory=list)
    features: dict[str, float] = field(default_factory=dict)
    engines: dict[str, Any] = field(default_factory=dict)
    transcript: str | None = None
    transcript_analysis: dict | None = None
    waveform: list[float] = field(default_factory=list)
    spectrogram: list[list[float]] = field(default_factory=list)
    explanation: str = ""

    def to_dict(self) -> dict:
        return {
            "risk_score": round(self.risk_score, 1),
            "label": self.label,
            "indicators": self.indicators,
            "features": {k: round(v, 5) for k, v in self.features.items()},
            "engines": self.engines,
            "transcript": self.transcript,
            "transcript_analysis": self.transcript_analysis,
            "waveform": self.waveform,
            "spectrogram": self.spectrogram,
            "explanation": self.explanation,
        }


class VoiceDetector:
    MODALITY = "voice"

    def __init__(self):
        self.neural = _SpoofModel()
        self.transcriber = _Transcriber()

    def analyze(self, path: str, transcribe: bool = True) -> VoiceResult:
        from .text_module import get_detector as get_text_detector, risk_label

        y, sr = load_audio(path)
        if len(y) == 0:
            return VoiceResult(0.0, "UNKNOWN", explanation="Audio file is empty or unreadable.")
        if len(y) > sr * MAX_SECONDS:
            y = y[: sr * MAX_SECONDS]

        feats = acoustic_features(y, sr)
        ac_score, reasons = score_acoustic(feats)
        neural_p = self.neural.predict(y, sr)

        engines: dict[str, Any] = {
            "acoustic": {"available": True, "score": round(ac_score, 1),
                         "artefacts_found": len(reasons)},
            "neural": {"available": neural_p is not None, "model": self.neural.name,
                       "score": round(neural_p * 100, 1) if neural_p is not None else None,
                       "note": self.neural.error if neural_p is None else None},
        }

        if neural_p is not None:
            score = 0.68 * neural_p * 100 + 0.32 * ac_score
        else:
            score = ac_score

        # Content check: what the caller *asks for* matters as much as the timbre.
        transcript = self.transcriber.transcribe(path) if transcribe else None
        t_analysis = None
        if transcript and len(transcript) > 20:
            tr = get_text_detector().analyze(transcript)
            t_analysis = tr.to_dict()
            engines["content"] = {"available": True, "score": round(tr.risk_score, 1)}
            # A perfectly natural human voice reading a scam script is still an
            # attack, so content can only raise the score, never lower it.
            score = max(score, 0.45 * score + 0.55 * tr.risk_score)
            for ind in tr.indicators[:4]:
                reasons.append({
                    "name": f"Spoken: {ind['name']}",
                    "detail": ind["description"] + "  Heard: \"" + ind["evidence"][0] + "\"",
                    "severity": ind["severity"],
                })
        elif transcribe:
            engines["content"] = {"available": False,
                                  "note": self.transcriber.error or "no speech detected"}

        score = max(0.0, min(100.0, score))
        return VoiceResult(
            risk_score=score,
            label=risk_label(score),
            indicators=reasons,
            features=feats,
            engines=engines,
            transcript=transcript,
            transcript_analysis=t_analysis,
            waveform=downsample_waveform(y),
            spectrogram=spectrogram_for_ui(y, sr),
            explanation=explain_voice(score, reasons, t_analysis),
        )

    def status(self) -> dict:
        return {
            "acoustic": {"loaded": True},
            "neural": {"loaded": self.neural.available, "model": self.neural.name,
                       "note": self.neural.error},
            "transcriber": {"loaded": self.transcriber._model is not None,
                            "model": self.transcriber.size, "note": self.transcriber.error},
        }


def downsample_waveform(y: np.ndarray, points: int = 700) -> list[float]:
    if len(y) == 0:
        return []
    step = max(1, len(y) // points)
    trimmed = y[: step * (len(y) // step)].reshape(-1, step)
    env = np.abs(trimmed).max(axis=1)
    peak = env.max() or 1.0
    return [round(float(v / peak), 4) for v in env[:points]]


def spectrogram_for_ui(y: np.ndarray, sr: int,
                       bins: int = 96, frames: int = 220) -> list[list[float]]:
    """Log-mel-ish magnitude grid, normalised 0-1, for the WebGL spectrogram."""
    if len(y) < 1024:
        return []
    mag = _stft_mag(y, 1024, max(256, len(y) // frames))
    mag = mag[:frames]
    db = 20 * np.log10(mag + 1e-8)
    # group linear bins into log-spaced bands so low frequencies get detail
    edges = np.unique(np.geomspace(1, db.shape[1] - 1, bins + 1).astype(int))
    grid = np.stack([db[:, edges[i]:edges[i + 1] + 1].mean(axis=1)
                     for i in range(len(edges) - 1)], axis=1)
    lo, hi = np.percentile(grid, 5), np.percentile(grid, 99)
    grid = np.clip((grid - lo) / (hi - lo + 1e-9), 0, 1)
    return [[round(float(v), 3) for v in row] for row in grid]


def explain_voice(score: float, reasons: list[dict], content: dict | None) -> str:
    if score >= 70:
        head = "This recording shows strong signs of synthetic or cloned speech."
    elif score >= 40:
        head = "This recording shows some characteristics of synthetic speech."
    else:
        head = "This recording looks consistent with a genuine human recording."
    if reasons:
        top = "; ".join(r["name"] for r in reasons[:3])
        head += f" Key signals: {top}."
    if content and content.get("risk_score", 0) >= 50:
        head += (" The spoken content also matches known social-engineering "
                 "scripting — verify the caller on a number you look up yourself.")
    return head


_detector: VoiceDetector | None = None


def get_detector() -> VoiceDetector:
    global _detector
    if _detector is None:
        _detector = VoiceDetector()
    return _detector
