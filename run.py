#!/usr/bin/env python3
"""
PhantomGuard launcher.

    python run.py                 start the dashboard + protection agent
    python run.py --port 9000     use a different port
    python run.py --no-browser    don't open a browser window
    python run.py --agent-only    headless 24/7 agent, no web server
    python run.py --setup         install dependencies and train the text model
    python run.py --check         report which engines are available
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import threading
import time
import webbrowser

# Windows consoles default to cp1252, which cannot encode the ✓/· marks and
# banner this script prints. Fixes every print here, not just one.
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

ROOT = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.join(ROOT, "backend")
sys.path.insert(0, BACKEND)

ENV_FILE = os.path.join(ROOT, ".env")


def load_env(path: str = ENV_FILE) -> list[str]:
    """Read KEY=VALUE lines from .env into os.environ.

    Without this the PG_SMTP_* credentials have to be re-exported in every new
    shell, which is why sign-in codes kept falling back to dev mode. A real
    environment variable always wins, so an explicit export still overrides the
    file. stdlib only — no python-dotenv dependency for 15 lines of parsing.
    """
    if not os.path.exists(path):
        return []
    loaded = []
    try:
        with open(path, encoding="utf-8") as fh:
            for raw in fh:
                line = raw.strip()
                if line.startswith("export "):      # tolerate pasted bash syntax
                    line = line[7:].strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                key = key.strip()
                value = value.strip()
                if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                    value = value[1:-1]             # strip matching quotes only
                if key and key not in os.environ:
                    os.environ[key] = value
                    loaded.append(key)
    except OSError as exc:
        print(f"  could not read {path}: {exc}")
    return loaded

BANNER = r"""
   ___  _                 _               ___                     _
  / _ \| |__   __ _ _ __ | |_ ___  _ __  / _ \ _   _  __ _ _ __ __| |
 | |_| | '_ \ / _` | '_ \| __/ _ \| '_ \| | | | | | |/ _` | '__/ _` |
 |  __/| | | | (_| | | | | || (_) | | | | |_| | |_| | (_| | | | (_| |
 |_|   |_| |_|\__,_|_| |_|\__\___/|_| |_|\____/\__,_|\__,_|_|  \__,_|
        multi-modal social engineering defense  ·  all on-device
"""

CORE = ["fastapi", "uvicorn[standard]", "python-multipart", "numpy", "pandas",
        "scikit-learn", "joblib", "Pillow", "cryptography"]
ENGINES = ["opencv-python-headless>=4.8,<5", "librosa", "soundfile"]
NEURAL = ["torch", "transformers"]
EXTRA = ["faster-whisper", "pyperclip"]


def pip_install(pkgs: list[str]) -> bool:
    cmd = [sys.executable, "-m", "pip", "install", "--upgrade", *pkgs]
    if sys.prefix == sys.base_prefix and os.name != "nt":
        cmd.append("--break-system-packages")   # system python on Linux
    print("  $", " ".join(cmd[:6]), "…")
    return subprocess.call(cmd) == 0


def check() -> dict:
    """Report which engines this machine can run."""
    def probe(mod: str) -> bool:
        try:
            __import__(mod)
            return True
        except Exception:
            return False

    def opencv_face_detection() -> bool:
        try:
            import cv2
            base = getattr(getattr(cv2, "data", None), "haarcascades", "")
            return (callable(getattr(cv2, "CascadeClassifier", None))
                    and os.path.exists(os.path.join(
                        base, "haarcascade_frontalface_default.xml")))
        except Exception:
            return False

    found = {
        "fastapi": probe("fastapi"), "sklearn": probe("sklearn"),
        "numpy": probe("numpy"), "pandas": probe("pandas"),
        "opencv": opencv_face_detection(), "librosa": probe("librosa"),
        "soundfile": probe("soundfile"), "torch": probe("torch"),
        "transformers": probe("transformers"),
        "whisper": probe("faster_whisper") or probe("whisper"),
        "pyperclip": probe("pyperclip"),
        "cryptography": probe("cryptography"),
        "text_model": os.path.exists(os.path.join(BACKEND, "models", "text_model.joblib")),
        "corpus": os.path.exists(os.path.join(BACKEND, "data", "scam_corpus.csv")),
    }

    print("\n  Engine availability")
    print("  " + "-" * 56)
    rows = [
        ("Web server + API", found["fastapi"], "required"),
        ("Text — manipulation rules", True, "always on"),
        ("Text — statistical model", found["sklearn"] and found["text_model"],
         "run: python run.py --setup"),
        ("Text — fine-tuned BERT", found["transformers"] and found["torch"],
         "pip install torch transformers"),
        ("Voice — acoustic forensics", found["numpy"], "required"),
        ("Voice — audio decoding", found["librosa"] or found["soundfile"],
         "pip install librosa soundfile"),
        ("Voice — wav2vec2 spoof model", found["transformers"] and found["torch"],
         "pip install torch transformers"),
        ("Voice — transcription", found["whisper"], "pip install faster-whisper"),
        ("Video — frame + face forensics", found["opencv"],
         "pip install 'opencv-python-headless>=4.8,<5'"),
        ("Video — neural deepfake model", found["transformers"] and found["torch"],
         "pip install torch transformers"),
        ("Clipboard watcher", found["pyperclip"], "pip install pyperclip"),
        ("Encrypted API-key vault", found["cryptography"], "pip install cryptography"),
    ]
    for name, ok, hint in rows:
        mark = "✓" if ok else "·"
        note = "" if ok else f"   → {hint}"
        print(f"   {mark} {name:34}{note}")
    print("  " + "-" * 56)
    core_ok = found["fastapi"] and found["numpy"]
    print("  Ready to run.\n" if core_ok else
          "  Missing core packages — run: python run.py --setup\n")
    return found


def setup(full: bool = False) -> int:
    print(BANNER)
    print("Installing core packages…")
    if not pip_install(CORE):
        print("Core install failed.")
        return 1
    print("\nInstalling detection engines…")
    pip_install(ENGINES)
    print("\nInstalling optional extras…")
    pip_install(EXTRA)
    if full:
        print("\nInstalling neural models (large — torch + transformers)…")
        pip_install(NEURAL)

    corpus = os.path.join(BACKEND, "data", "scam_corpus.csv")
    if not os.path.exists(corpus):
        print("\nBuilding the scam corpus…")
        subprocess.call([sys.executable, "data/prepare_dataset.py"], cwd=BACKEND)

    model = os.path.join(BACKEND, "models", "text_model.joblib")
    if not os.path.exists(model):
        print("\nTraining the text detection model…")
        subprocess.call([sys.executable, "train_text.py"], cwd=BACKEND)

    print("\nSetup complete. Start with:  python run.py")
    check()
    return 0


def serve(port: int, host: str, open_browser: bool, reload: bool) -> int:
    try:
        import uvicorn
    except ImportError:
        print("FastAPI/uvicorn are not installed. Run:  python run.py --setup")
        return 1

    print(BANNER)
    check()
    url = f"http://{'127.0.0.1' if host == '0.0.0.0' else host}:{port}"
    if open_browser:
        threading.Thread(
            target=lambda: (time.sleep(1.8), webbrowser.open(url)), daemon=True
        ).start()
    print(f"  Dashboard: {url}")
    print("  Ctrl-C to stop.\n")
    os.chdir(BACKEND)
    uvicorn.run("app:app", host=host, port=port, reload=reload, log_level="info")
    return 0


def agent_only() -> int:
    print(BANNER)
    from monitor.agent import main as agent_main
    return agent_main()


def test_email(to: str) -> int:
    """Send one real sign-in code so delivery is proven before a live demo."""
    import secrets

    from auth import mailer

    print(BANNER)
    cfg = mailer.config_summary()
    print("  Email delivery configuration")
    print("  " + "-" * 56)
    print(f"   mode : {cfg['mode']}")
    print(f"   host : {cfg['host'] or 'not set'}")
    print(f"   port : {cfg['port']}")
    print(f"   from : {cfg['from'] or 'not set'}")
    if cfg["missing"]:
        print(f"   missing : {', '.join(cfg['missing'])}")
    print("  " + "-" * 56)

    if not cfg["configured"]:
        print("\n  SMTP is not configured, so codes only print to this console.")
        print("  Missing: " + ", ".join(cfg["missing"]))
        print(f"\n  Put them in {ENV_FILE}")
        print("  Copy .env.example to .env and fill in the four values.")
        print("  Gmail needs an app password, not your account password.\n")
        print("  For the hosted website, set these on the Render backend service,")
        print("  not in Vercel frontend settings or your local .env file.\n")
        return 1

    code = f"{secrets.randbelow(1_000_000):06d}"
    print(f"\n  Sending a test code to {to} …")
    result = mailer.send_code(to, code, 600)
    if result["delivered"]:
        print(f"\n  Delivered. Check {to} for code {code}.")
        print("  Sign-in codes will now arrive by email.\n")
        return 0

    print(f"\n  Not delivered. Mode: {result['mode']}")
    print(f"  {result.get('note', '')}")
    if result.get("error"):
        print(f"  SMTP response: {result['error']}")
    print("\n  Common causes:")
    print("   · Gmail rejects account passwords. Generate an app password at")
    print("     myaccount.google.com/apppasswords, which needs 2-step verification on.")
    print("   · Wrong port. Use 587 for STARTTLS or 465 for implicit TLS.")
    print("   · A firewall or hosting provider blocking outbound SMTP.\n")
    return 1


def test_sms(to: str) -> int:
    """Send one real sign-in code by SMS so delivery is proven before a demo."""
    import secrets

    from auth import service as auth
    from auth import sms

    print(BANNER)
    cfg = sms.config_summary()
    print("  Text message delivery configuration")
    print("  " + "-" * 56)
    print(f"   mode     : {cfg['mode']}")
    print(f"   provider : {cfg['provider'] or 'not set'}")
    print(f"   from     : {cfg['from'] or 'n/a for this provider'}")
    print(f"   default country code : {auth.default_country_code()}")
    print("  " + "-" * 56)

    try:
        number = auth.normalise_phone(to)
    except auth.AuthError as exc:
        print(f"\n  {exc}\n")
        return 1
    print(f"\n  {to}  normalises to  {number}")

    if not cfg["configured"]:
        print("\n  No SMS gateway is configured, so codes only print to this console.")
        print("  Phone sign-in still works that way, which is enough for a local demo.")
        print(f"\n  To send real texts, set PG_SMS_PROVIDER in {ENV_FILE}")
        print("  to twilio, fast2sms or http, with that provider's credentials.")
        print("  See .env.example for the free options.\n")
        return 1

    code = f"{secrets.randbelow(1_000_000):06d}"
    print(f"  Sending a test code to {number} via {cfg['provider']} …")
    result = sms.send_code(number, code, 600)
    if result["delivered"]:
        print(f"\n  Delivered. Check {number} for code {code}.\n")
        return 0

    print(f"\n  Not delivered. Mode: {result['mode']}")
    print(f"  {result.get('note', '')}")
    print("\n  Common causes:")
    print("   · A Twilio trial account may only text numbers you have verified")
    print("     in the Twilio console.")
    print("   · Fast2SMS sends only to Indian 10-digit numbers.")
    print("   · Indian bulk routes need DLT registration; the Fast2SMS OTP route")
    print("     does not.\n")
    return 1


def test_alert() -> int:
    """Fire one scam alert through every channel, to prove notifications work."""
    from monitor import notify

    print(BANNER)
    level = notify.alert_threshold()
    to = notify._recipient()
    print("  Scam alert configuration")
    print("  " + "-" * 56)
    print(f"   desktop toasts : {'on' if notify._ENABLED else 'off (PG_NOTIFY=0)'}")
    print(f"   alerts at      : {level} risk and above")
    print(f"   email to       : {to or 'nobody — set PG_ALERT_EMAIL or grant consent'}")
    print("  " + "-" * 56)

    from auth import mailer
    if not mailer.is_configured():
        print("\n  SMTP is not configured, so only the desktop toast will fire.")
        print("  Set the PG_SMTP_* values in .env to also get email alerts.")

    print(f"\n  Firing a test {level}-risk alert …")
    notify.scam_alert(level, "HIGH RISK", 87.0, "test",
                      "Your account is suspended. Verify now to avoid closure.",
                      ["urgency pressure", "authority impersonation",
                       "credential request"])
    time.sleep(4)        # alerts are fire-and-forget threads
    print("\n  Sent. You should have seen a desktop notification.")
    if mailer.is_configured() and to:
        print(f"  An alert email should be arriving at {to}.")
    print()
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="PhantomGuard")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--reload", action="store_true", help="dev auto-reload")
    ap.add_argument("--setup", action="store_true", help="install deps + train")
    ap.add_argument("--full", action="store_true", help="with --setup: also install torch")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--agent-only", action="store_true", help="headless 24/7 agent")
    ap.add_argument("--test-email", metavar="ADDRESS",
                    help="send one real sign-in code to prove SMTP works")
    ap.add_argument("--test-sms", metavar="NUMBER",
                    help="send one real sign-in code by SMS to prove it works")
    ap.add_argument("--test-alert", action="store_true",
                    help="fire one scam alert to prove notifications work")
    args = ap.parse_args()

    # Before anything reads os.environ — app.py and auth/service.py both read
    # their settings at import time.
    loaded = load_env()
    if loaded:
        print(f"  loaded {len(loaded)} setting(s) from .env: {', '.join(loaded)}")

    if args.test_email:
        return test_email(args.test_email)
    if args.test_sms:
        return test_sms(args.test_sms)
    if args.test_alert:
        return test_alert()
    if args.setup:
        return setup(full=args.full)
    if args.check:
        print(BANNER)
        check()
        return 0
    if args.agent_only:
        return agent_only()
    return serve(args.port, args.host, not args.no_browser, args.reload)


if __name__ == "__main__":
    raise SystemExit(main())
