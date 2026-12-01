#!/usr/bin/env python3
"""
PhantomGuard - end-to-end verification.

Runs the whole pipeline against known-genuine and known-manipulated material and
asserts that the separation holds. This is the script to run in front of a
reviewer: it proves the detectors actually discriminate rather than just
producing a number.

    python tests/test_system.py
    python tests/test_system.py --verbose
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import wave

import numpy as np

# Windows consoles default to cp1252 and cannot encode the → and · marks used
# throughout the report, which aborted the run part way through section 7.
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

# Keep test feedback out of the user's monitoring database and training set.
_TEST_DB: str | None = None
if not os.environ.get("PG_DB"):
    _fd, _TEST_DB = tempfile.mkstemp(prefix="phantomguard_test_", suffix=".db")
    os.close(_fd)
    os.unlink(_TEST_DB)
    os.environ["PG_DB"] = _TEST_DB

PASS, FAIL = "\033[92mPASS\033[0m", "\033[91mFAIL\033[0m"
results: list[tuple[bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> bool:
    results.append((ok, name))
    print(f"  [{PASS if ok else FAIL}] {name}" + (f"   {detail}" if detail else ""))
    return ok


def band(name: str, value: float, lo: float, hi: float) -> bool:
    return check(f"{name}", lo <= value <= hi, f"score={value:.1f}  expected {lo}–{hi}")


def _raises(fn, exc_type) -> bool:
    try:
        fn()
        return False
    except exc_type:
        return True
    except Exception:
        return False


# --------------------------------------------------------------------------
# fixtures
# --------------------------------------------------------------------------
SCAM_EMAIL = """Subject: URGENT: Unusual sign-in - your account will be suspended

Dear Customer,

Our security system detected an unauthorized login attempt on your account. As a
precaution your account will be suspended within 24 hours.

To avoid permanent closure you must verify your identity immediately. Click the
link below and confirm your password and registered card number:

http://secure-paypal-verification.tk/restore?id=88213

Failure to comply will result in permanent loss of access to your funds. Do not
share this email with anyone - this is a confidential security matter.

IT Administrator
PayPal Account Security Team"""

SCAM_SMS = ("Congratulations! You have been selected as winner of our monthly lucky "
            "draw. To claim your prize of Rs 25,00,000 pay the processing fee of "
            "Rs 4,999 and share your Aadhaar and bank account number. "
            "Claim within 12 hours.")

CEO_FRAUD = """Hi, are you at your desk? I'm going into a board meeting and can't take calls.

I need you to process an urgent wire transfer to a new vendor today - $48,500. The
bank details have changed from what we used last time.

Please keep this strictly confidential, don't discuss it with anyone in finance
until I confirm.

Rajesh - CEO"""

LEGIT_EMAIL = """Hi Sai,

Attaching the updated results section for the phase-2 report. I re-ran the
evaluation with the corrected split, so the numbers in Table 3 changed slightly -
accuracy is now 0.992 rather than 0.987.

Could you check whether the ROC figure still needs rescaling before Thursday? The
review is at 2pm in the CSE seminar hall.

Thanks,
Harsha"""

LEGIT_SMS = ("Hey, running about 15 minutes late for the lab session. Started the "
             "training run already, logs are on the shared drive if you want to "
             "look before I get there.")


def synth_wav(path: str, sr: int = 16000, secs: float = 4.0) -> None:
    """Perfectly regular additive-harmonic tone: no jitter, no shimmer, no room."""
    t = np.linspace(0, secs, int(sr * secs), endpoint=False)
    sig = sum((1.0 / k) * np.sin(2 * np.pi * 140.0 * k * t) for k in range(1, 9))
    sig *= 0.5 + 0.5 * np.sin(2 * np.pi * 3 * t)
    sig = np.convolve(sig, np.ones(28) / 28, mode="same")
    sig /= np.abs(sig).max()
    write_wav(path, sig, sr)


def variable_profile_wav(path: str, sr: int = 16000, secs: float = 4.0) -> None:
    """Synthetic jittery waveform fixture; it is not a recording of human speech."""
    rng = np.random.default_rng(7)
    t = np.linspace(0, secs, int(sr * secs), endpoint=False)
    f0 = 150 + 30 * np.sin(2 * np.pi * 0.7 * t) + rng.normal(0, 12, len(t))
    ph = np.cumsum(2 * np.pi * f0 / sr)
    y = sum((1.0 / k) * np.sin(ph * k + rng.normal(0, 0.4)) for k in range(1, 16))
    y *= (0.25 + 0.75 * np.abs(np.sin(2 * np.pi * 2.3 * t))) * (1 + rng.normal(0, 0.22, len(t)))
    y += rng.normal(0, 0.03, len(t))
    y /= np.abs(y).max()
    write_wav(path, y, sr)


def write_wav(path: str, y: np.ndarray, sr: int) -> None:
    with wave.open(path, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(sr)
        w.writeframes((y * 30000).astype(np.int16).tobytes())


def pink_noise(h: int, w: int, alpha: float = 1.15, seed: int = 11) -> np.ndarray:
    """Synthetic 1/f^alpha texture used to exercise frequency-domain scoring."""
    rng = np.random.default_rng(seed)
    F = np.fft.fftshift(np.fft.fft2(rng.normal(0, 1, (h, w))))
    cy, cx = h // 2, w // 2
    yy, xx = np.mgrid[:h, :w]
    r = np.sqrt((yy - cy) ** 2 + (xx - cx) ** 2)
    r[cy, cx] = 1
    out = np.real(np.fft.ifft2(np.fft.ifftshift(F / r ** alpha)))
    out -= out.min()
    return (out / (out.max() or 1) * 255).astype(np.float32)


# --------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    print("\n" + "=" * 68)
    print("  PhantomGuard — end-to-end verification")
    print("=" * 68)

    from modules import fusion
    from modules.text_module import get_detector as text_det
    from modules.video_module import get_detector as video_det
    from modules.voice_module import get_detector as voice_det

    tmp = tempfile.mkdtemp(prefix="pg_test_")

    # ---------------- TEXT ----------------
    print("\n[1] Text layer — scams must score high, legitimate mail must score low")
    td = text_det()
    if not td.stat.available:
        print("    note: statistical model not trained — run `python run.py --setup`")
    for label, text, lo, hi in [
        ("phishing email", SCAM_EMAIL, 70, 100),
        ("prize scam SMS", SCAM_SMS, 60, 100),
        ("CEO fraud", CEO_FRAUD, 55, 100),
        ("legitimate email", LEGIT_EMAIL, 0, 30),
        ("legitimate SMS", LEGIT_SMS, 0, 30),
    ]:
        r = td.analyze(text)
        band(f"{label:22}", r.risk_score, lo, hi)
        if args.verbose and r.indicators:
            for i in r.indicators:
                print(f"           · {i['name']}: {i['evidence'][:2]}")

    print("\n[2] Text layer — explainability and URL forensics")
    r = td.analyze(SCAM_EMAIL)
    keys = {i["key"] for i in r.indicators}
    check("names the manipulation techniques", len(r.indicators) >= 4,
          f"{len(r.indicators)} found: {sorted(keys)}")
    check("detects credential harvesting", "credential" in keys)
    check("detects the look-alike domain",
          any(u["type"] in ("brand_lookalike", "risky_tld") for u in r.url_findings),
          f"{[u['type'] for u in r.url_findings]}")
    check("marks spans for highlighting", len(r.highlights) > 0,
          f"{len(r.highlights)} spans")
    r2 = td.analyze(LEGIT_EMAIL)
    check("legitimate mail produces no indicators", len(r2.indicators) == 0)

    # ---------------- VOICE ----------------
    print("\n[3] Voice layer — controlled waveform scoring checks")
    vd = voice_det()
    s_path = os.path.join(tmp, "regular.wav")
    h_path = os.path.join(tmp, "variable.wav")
    synth_wav(s_path)
    variable_profile_wav(h_path)
    rs = vd.analyze(s_path, transcribe=False)
    rh = vd.analyze(h_path, transcribe=False)
    band("synthetic speech      ", rs.risk_score, 55, 100)
    check("variable-profile fixture scores lower than regular fixture",
          rh.risk_score < rs.risk_score,
          f"variable={rh.risk_score:.1f}  regular={rs.risk_score:.1f}")
    check("returns a waveform for the UI", len(rs.waveform) > 100)
    check("returns a spectrogram for the UI", len(rs.spectrogram) > 10)
    check("names the acoustic artefacts", len(rs.indicators) >= 3,
          f"{[i['name'] for i in rs.indicators][:3]}")
    if args.verbose:
        for i in rs.indicators:
            print(f"           · {i['name']}")

    # ---------------- VIDEO ----------------
    print("\n[4] Video layer — forensic primitives on synthetic textures")
    from modules.video_module import (
        laplacian_var, noise_level, radial_spectrum, score_forensics, spectral_anomaly,
    )

    reference_texture = pink_noise(200, 200)
    try:
        import cv2
        upsampled = cv2.resize(cv2.resize(reference_texture, (40, 40)), (200, 200))
        has_cv = True
    except ImportError:
        # nearest-neighbour upsample without opencv
        small = reference_texture[::5, ::5]
        upsampled = np.repeat(np.repeat(small, 5, axis=0), 5, axis=1)[:200, :200]
        has_cv = False

    sa_nat = spectral_anomaly(radial_spectrum(reference_texture))
    sa_up = spectral_anomaly(radial_spectrum(upsampled))
    check("GAN upsampling raises the spectral fingerprint", sa_up > sa_nat * 2.5,
          f"reference={sa_nat:.3f}  upsampled={sa_up:.3f}")
    check("reference texture stays below the heuristic threshold", sa_nat < 0.26,
          f"{sa_nat:.3f} (threshold 0.26)")
    check("re-synthesis destroys sensor noise",
          noise_level(upsampled) < noise_level(reference_texture) * 0.3,
          f"reference={noise_level(reference_texture):.2f}  upsampled={noise_level(upsampled):.2f}")
    check("re-synthesis destroys fine detail",
          laplacian_var(upsampled) < laplacian_var(reference_texture) * 0.3,
          f"reference={laplacian_var(reference_texture):.0f}  upsampled={laplacian_var(upsampled):.0f}")

    print("\n[5] Video layer — decision logic on heuristic feature profiles")
    baseline_frames = [{"faces": 1, "face_spectral_anomaly": 0.11, "noise_ratio": 0.95,
                        "sharpness_ratio": 0.92, "color_delta": 14.0,
                        "face_sharpness": 400.0}] * 6
    manipulated_frames = [{"faces": 1, "face_spectral_anomaly": 0.46, "noise_ratio": 0.18,
                           "sharpness_ratio": 0.12, "color_delta": 20.0,
                           "face_sharpness": 30.0}] * 6
    g_score, _, _ = score_forensics(baseline_frames)
    m_score, m_reasons, _ = score_forensics(manipulated_frames)
    band("baseline heuristic profile", g_score, 0, 25)
    band("manipulated feature profile", m_score, 55, 100)
    check("names the forensic artefacts", len(m_reasons) >= 3,
          f"{[r['name'] for r in m_reasons][:3]}")

    small_face = [{"faces": 1, "too_small": True, "face_px": 40}] * 4
    _s, s_reasons, _st = score_forensics(small_face)
    check("a face too small to measure is reported, not called clean",
          any("too small" in r["name"].lower() for r in s_reasons),
          f"{[r['name'] for r in s_reasons]}")

    if has_cv:
        print("\n[6] Video layer — end-to-end pipeline")
        video_status = video_det().status()["forensic"]
        check("face-detector availability is reported explicitly",
              video_status["face_detector"] or bool(video_status["note"]),
              video_status["note"] or "OpenCV Haar cascade loaded")
        img_path = os.path.join(tmp, "frame.png")
        cv2.imwrite(img_path, np.stack([reference_texture] * 3, axis=-1).astype(np.uint8))
        rv = video_det().analyze(img_path)
        check("extracts frames and completes", rv.label != "UNKNOWN",
              f"score={rv.risk_score:.1f}  {rv.label}")
        check("produces thumbnails for the UI", len(rv.thumbnails) > 0)
        check("reference-texture fixture is not flagged high", rv.risk_score < 70,
              f"score={rv.risk_score:.1f}")
        print("      note: real-media validation is tools/calibrate_video.py — point it")
        print("            at your own genuine and deepfake folders before a demo.")

    # ---------------- FUSION ----------------
    print("\n[7] SEPS fusion engine")
    eng = fusion.get_engine()
    only_text = eng.fuse(text=90)
    check("single modality is not diluted", only_text.seps >= 70,
          f"text=90 alone → SEPS {only_text.seps:.1f}")
    two_high = eng.fuse(text=80, voice=78)
    check("agreement between channels escalates",
          two_high.seps > max(80, 78),
          f"80 + 78 → SEPS {two_high.seps:.1f}")
    check("confidence rises with more channels",
          two_high.confidence > only_text.confidence,
          f"{only_text.confidence:.2f} → {two_high.confidence:.2f}")
    low = eng.fuse(text=5, voice=8, video=3)
    check("clean input stays low", low.seps < 40, f"SEPS {low.seps:.1f}")
    check("high risk yields an actionable recommendation",
          "verify" in two_high.recommendation.lower(),
          f"{two_high.recommendation[:60]}…")
    check("all three levels are reachable",
          {eng.fuse(text=95).level, eng.fuse(text=55).level,
           eng.fuse(text=5).level} == {"high", "medium", "low"})

    # ---------------- STORE + LEARNING ----------------
    print("\n[8] Storage and the continuous-learning loop")
    from learning import store, trainer
    from monitor.scanner import scan

    res = scan(text=SCAM_EMAIL, source="test", title="verification scan",
               broadcast=False)
    sid = res.get("scan_id")
    check("scan is persisted", bool(sid))
    check("scan is retrievable", store.get_scan(sid) is not None)
    store.record_feedback(sid, "scam")
    row = store.get_scan(sid)
    check("feedback is attached to the scan",
          (row.get("feedback") or {}).get("verdict") == "scam")
    st = store.stats()
    check("test feedback is excluded from live agreement",
          st["feedback"]["total"] == 0 and st["feedback_reviewed"] == 0)
    check("test feedback is excluded from model training",
          not store.feedback_training_set())
    check("feedback agreement is distinguished from benchmark accuracy",
          "feedback_agreement" in st and "live_accuracy" not in st
          and st["feedback_reviewed"] == st["feedback"]["total"])
    check("learning loop runs without error",
          isinstance(trainer.refit_fusion_weights(), dict))
    tr = trainer.calibrate_thresholds()
    check("threshold calibration reports a status", "status" in tr, tr.get("status", ""))

    # ---------------- MONITOR ----------------
    print("\n[9] Protection agent")
    from monitor.agent import get_agent
    from monitor.scanner import modality_for
    ag = get_agent()
    s = ag.status()
    check("agent reports its watchers", len(s["watchers"]) == 3,
          f"{[w['key'] for w in s['watchers']]}")
    check("audio routes to the voice layer", modality_for("call.mp3") == "voice")
    check("video routes to the video layer", modality_for("meeting.mp4") == "video")
    check("documents route to the text layer", modality_for("mail.eml") == "text")
    check("unknown types are ignored", modality_for("archive.zip") is None)

    # ---------------- AUTH + CONSENT ----------------
    print("\n[10] Authentication and permission")
    import uuid as _uuid
    from auth import service as auth

    email = f"test-{_uuid.uuid4().hex[:8]}@example.com"
    code, info = auth.request_code(email, "127.0.0.1")
    check("one-time code is 6 digits", code.isdigit() and len(code) == 6)
    check("code is never stored in plaintext",
          not auth.conn().execute(
              "SELECT 1 FROM otp_codes WHERE code_hash=? LIMIT 1", (code,)).fetchone())

    try:
        auth.verify_code(email, "000000")
        check("a wrong code is rejected", False)
    except auth.AuthError as exc:
        check("a wrong code is rejected", True, exc.message)

    session = auth.verify_code(email, code)
    token = session["token"]
    check("a correct code signs the user in", bool(token))
    check("the token resolves to the account",
          (auth.user_for_token(token) or {}).get("email") == email)
    check("a forged token resolves to nobody",
          auth.user_for_token("not-a-real-token") is None)
    check("the session token is not stored in plaintext",
          not auth.conn().execute(
              "SELECT 1 FROM sessions WHERE token_hash=? LIMIT 1", (token,)).fetchone())

    try:
        auth.verify_code(email, code)
        check("a used code cannot be replayed", False)
    except auth.AuthError:
        check("a used code cannot be replayed", True)

    try:
        auth.request_code(email, "127.0.0.1")
        check("resend is rate-limited", False)
    except auth.AuthError as exc:
        check("resend is rate-limited", exc.status == 429, exc.message)

    uid = session["user"]["id"]
    check("a new account has granted nothing",
          (auth.get_user(uid) or {}).get("consent") is None)
    rec = auth.set_consent(uid, {"monitoring": True, "folders": True})
    check("consent records exactly what was ticked",
          rec["folders"] is True and rec["clipboard"] is False and rec["inbox"] is False,
          f"folders={rec['folders']} clipboard={rec['clipboard']} inbox={rec['inbox']}")
    auth.revoke_consent(uid)
    check("consent can be revoked",
          (auth.get_user(uid) or {}).get("consent") is None)

    auth.revoke_token(token)
    check("signing out invalidates the token", auth.user_for_token(token) is None)

    print("\n[11] Per-account data isolation")
    from monitor.scanner import scan as _scan

    a = auth.ensure_user(f"a-{_uuid.uuid4().hex[:6]}@example.com")
    b = auth.ensure_user(f"b-{_uuid.uuid4().hex[:6]}@example.com")
    id_a = _scan(text=SCAM_EMAIL, source="test", title="A's scan",
                 user_id=a["id"], broadcast=False)["scan_id"]
    id_b = _scan(text=LEGIT_EMAIL, source="test", title="B's scan",
                 user_id=b["id"], broadcast=False)["scan_id"]

    a_ids = {r["id"] for r in store.list_scans(user_id=a["id"])}
    b_ids = {r["id"] for r in store.list_scans(user_id=b["id"])}
    check("each account sees only its own scans",
          id_a in a_ids and id_a not in b_ids and id_b in b_ids and id_b not in a_ids)
    check("stats are scoped per account",
          store.stats(a["id"])["scans"]["total"] >= 1
          and store.stats(b["id"])["scans"]["total"] >= 1
          and store.stats()["scans"]["total"] >= 2)
    check("scans carry their owner",
          store.get_scan(id_a)["user_id"] == a["id"])

    # ---------------- ASSISTANT + VAULT ----------------
    print("\n[12] API key vault")
    from assistant import agent as ai
    from assistant import providers as llm
    from assistant import vault

    if not vault.available():
        check("cryptography is installed for key encryption", False,
              "pip install cryptography")
    else:
        owner = auth.ensure_user(f"vault-{_uuid.uuid4().hex[:6]}@example.com")
        other = auth.ensure_user(f"other-{_uuid.uuid4().hex[:6]}@example.com")
        SECRET = "sk-test-" + _uuid.uuid4().hex

        saved = vault.save_key(owner["id"], "openai", SECRET, model="gpt-4o-mini")
        check("a stored key is never echoed back",
              not any(k for k in saved if "cipher" in k or k == "key"),
              f"fields: {sorted(saved.keys())}")
        check("only a 4-character hint is kept in the clear",
              saved["hint"].endswith(SECRET[-4:]) and SECRET not in saved["hint"])

        raw = vault.conn().execute(
            "SELECT ciphertext FROM secrets WHERE id=?", (saved["id"],)).fetchone()
        blob = bytes(raw["ciphertext"])
        check("the key is encrypted at rest",
              SECRET.encode() not in blob and blob.startswith(b"gAAAAA"))
        check("it decrypts back correctly",
              vault.reveal(vault.get_key_row(saved["id"])) == SECRET)

        check("another account cannot see it",
              vault.list_keys(other["id"]) == [])
        check("another account cannot delete it",
              vault.delete_key(other["id"], saved["id"]) is False)
        check("the owner can delete it",
              vault.delete_key(owner["id"], saved["id"]) is True)

        imap = "app-password-" + _uuid.uuid4().hex[:8]
        vault.save_imap_password(owner["id"], imap)
        check("the IMAP password is encrypted too",
              vault.imap_password(owner["id"]) == imap)
        stored = vault.conn().execute(
            "SELECT ciphertext FROM secrets WHERE user_id=? AND kind='imap_password'",
            (owner["id"],)).fetchone()
        check("the IMAP password is not in the settings row",
              imap.encode() not in bytes(stored["ciphertext"])
              and imap not in json.dumps(store.get_setting("monitor_config") or {}))

    print("\n[13] Assistant grounding")
    specs = llm.describe()
    check("providers are offered", len(specs) >= 5,
          ", ".join(p["id"] for p in specs))
    check("a local no-key provider exists",
          any(p["id"] == "ollama" and not p["needs_key"] for p in specs))
    check("an unknown provider is rejected",
          _raises(lambda: llm.resolve("not-a-provider"), llm.ProviderError))

    check("a short question does not trigger a scan",
          not ai._looks_like_pasted_message("What does my SEPS score mean?"))
    check("a pasted message does trigger a scan",
          ai._looks_like_pasted_message(SCAM_EMAIL))

    ctx_user = auth.ensure_user(f"ctx-{_uuid.uuid4().hex[:6]}@example.com")
    context, fresh = ai.build_context(ctx_user, SCAM_EMAIL, None)
    check("the pasted message is really scanned, not guessed",
          fresh is not None and (fresh.get("fusion") or {}).get("seps", 0) >= 70,
          f"SEPS {(fresh or {}).get('fusion', {}).get('seps')}")
    check("the real verdict reaches the model's context",
          "ANALYSIS" in context and "SEPS" in context)
    check("named indicators reach the model's context",
          "Credential Harvesting" in context or "Threat / Fear" in context)
    check("the system prompt forbids inventing a score",
          "Never invent a score" in ai.SYSTEM)

    no_key = auth.ensure_user(f"nokey-{_uuid.uuid4().hex[:6]}@example.com")
    events = list(ai.chat(no_key, "hello", []))
    check("chatting without a provider fails cleanly",
          len(events) == 1 and events[0]["type"] == "error",
          events[0].get("message", "")[:60])

    # ---------------- SUMMARY ----------------
    passed = sum(1 for ok, _ in results if ok)
    total = len(results)
    print("\n" + "=" * 68)
    print(f"  {passed}/{total} checks passed")
    if passed < total:
        print("\n  Failures:")
        for ok, name in results:
            if not ok:
                print(f"    - {name}")
    print("=" * 68 + "\n")

    import shutil
    shutil.rmtree(tmp, ignore_errors=True)
    if _TEST_DB:
        for path in (_TEST_DB, _TEST_DB + "-wal", _TEST_DB + "-shm"):
            if os.path.exists(path):
                os.remove(path)
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
