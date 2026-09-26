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

ROOT = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.join(ROOT, "backend")
sys.path.insert(0, BACKEND)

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
ENGINES = ["opencv-python-headless", "librosa", "soundfile"]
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

    found = {
        "fastapi": probe("fastapi"), "sklearn": probe("sklearn"),
        "numpy": probe("numpy"), "pandas": probe("pandas"),
        "opencv": probe("cv2"), "librosa": probe("librosa"),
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
         "pip install opencv-python-headless"),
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
    args = ap.parse_args()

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
