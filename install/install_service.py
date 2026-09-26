#!/usr/bin/env python3
"""
PhantomGuard - always-on service installer.

Registers PhantomGuard so the protection agent starts at login and keeps
running in the background, on whichever platform you are on:

    Linux    -> systemd user unit   (~/.config/systemd/user/phantomguard.service)
    macOS    -> launchd agent       (~/Library/LaunchAgents/com.phantomguard.agent.plist)
    Windows  -> Task Scheduler task (PhantomGuard, trigger: at logon)

Usage:
    python install/install_service.py            install + start
    python install/install_service.py --agent    agent only, no web dashboard
    python install/install_service.py --uninstall
    python install/install_service.py --status
"""
from __future__ import annotations

import argparse
import os
import platform
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable
RUN = os.path.join(ROOT, "run.py")
LABEL = "com.phantomguard.agent"
NAME = "PhantomGuard"


def args_for(agent_only: bool) -> list[str]:
    return [PY, RUN, "--agent-only"] if agent_only else [PY, RUN, "--no-browser"]


# --------------------------------------------------------------------------
# Linux — systemd user unit
# --------------------------------------------------------------------------
def linux_unit_path() -> str:
    return os.path.expanduser("~/.config/systemd/user/phantomguard.service")


def linux_install(agent_only: bool) -> int:
    if not shutil_which("systemctl"):
        print("systemd not found. Add this to your desktop's autostart instead:")
        print("   " + " ".join(args_for(agent_only)))
        return 1
    path = linux_unit_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    unit = f"""[Unit]
Description=PhantomGuard — social engineering defense agent
After=network-online.target

[Service]
Type=simple
WorkingDirectory={ROOT}
ExecStart={' '.join(args_for(agent_only))}
Restart=always
RestartSec=10
Environment=PYTHONUNBUFFERED=1

[Install]
WantedBy=default.target
"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(unit)
    subprocess.call(["systemctl", "--user", "daemon-reload"])
    subprocess.call(["systemctl", "--user", "enable", "--now", "phantomguard.service"])
    print(f"Installed: {path}")
    print("  status:  systemctl --user status phantomguard")
    print("  logs:    journalctl --user -u phantomguard -f")
    print("\nTo keep it running when you are logged out:")
    print(f"  sudo loginctl enable-linger {os.environ.get('USER', '$USER')}")
    return 0


def linux_uninstall() -> int:
    subprocess.call(["systemctl", "--user", "disable", "--now", "phantomguard.service"])
    path = linux_unit_path()
    if os.path.exists(path):
        os.unlink(path)
        subprocess.call(["systemctl", "--user", "daemon-reload"])
    print("Removed the systemd unit.")
    return 0


def linux_status() -> int:
    return subprocess.call(["systemctl", "--user", "status", "phantomguard.service"])


# --------------------------------------------------------------------------
# macOS — launchd
# --------------------------------------------------------------------------
def mac_plist_path() -> str:
    return os.path.expanduser(f"~/Library/LaunchAgents/{LABEL}.plist")


def mac_install(agent_only: bool) -> int:
    path = mac_plist_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    prog = "".join(f"\n      <string>{a}</string>" for a in args_for(agent_only))
    logs = os.path.join(ROOT, "storage")
    os.makedirs(logs, exist_ok=True)
    plist = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{LABEL}</string>
  <key>ProgramArguments</key><array>{prog}
  </array>
  <key>WorkingDirectory</key><string>{ROOT}</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>{logs}/agent.log</string>
  <key>StandardErrorPath</key><string>{logs}/agent.err.log</string>
</dict>
</plist>
"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(plist)
    subprocess.call(["launchctl", "unload", path], stderr=subprocess.DEVNULL)
    rc = subprocess.call(["launchctl", "load", "-w", path])
    print(f"Installed: {path}")
    print(f"  logs: {logs}/agent.log")
    print("  stop: launchctl unload -w " + path)
    if not agent_only:
        print("\nNote: clipboard monitoring on macOS may ask for Accessibility "
              "permission the first time it reads the clipboard.")
    return rc


def mac_uninstall() -> int:
    path = mac_plist_path()
    subprocess.call(["launchctl", "unload", "-w", path], stderr=subprocess.DEVNULL)
    if os.path.exists(path):
        os.unlink(path)
    print("Removed the launchd agent.")
    return 0


def mac_status() -> int:
    return subprocess.call(["launchctl", "list", LABEL])


# --------------------------------------------------------------------------
# Windows — Task Scheduler
# --------------------------------------------------------------------------
def win_install(agent_only: bool) -> int:
    pyw = PY.replace("python.exe", "pythonw.exe")
    if not os.path.exists(pyw):
        pyw = PY
    cmd = f'"{pyw}" "{RUN}"' + (" --agent-only" if agent_only else " --no-browser")
    rc = subprocess.call([
        "schtasks", "/Create", "/TN", NAME, "/TR", cmd,
        "/SC", "ONLOGON", "/RL", "LIMITED", "/F",
    ])
    if rc == 0:
        subprocess.call(["schtasks", "/Run", "/TN", NAME])
        print(f"Installed scheduled task '{NAME}' (runs at logon).")
        print(f"  stop:   schtasks /End /TN {NAME}")
        print(f"  remove: python install/install_service.py --uninstall")
    else:
        print("Could not create the task. Try running this from an "
              "Administrator command prompt.")
    return rc


def win_uninstall() -> int:
    subprocess.call(["schtasks", "/End", "/TN", NAME], stderr=subprocess.DEVNULL)
    rc = subprocess.call(["schtasks", "/Delete", "/TN", NAME, "/F"])
    print("Removed the scheduled task." if rc == 0 else "Task not found.")
    return 0


def win_status() -> int:
    return subprocess.call(["schtasks", "/Query", "/TN", NAME, "/V", "/FO", "LIST"])


# --------------------------------------------------------------------------
def shutil_which(name: str) -> str | None:
    import shutil
    return shutil.which(name)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--agent", action="store_true",
                    help="install the headless agent only (no web dashboard)")
    ap.add_argument("--uninstall", action="store_true")
    ap.add_argument("--status", action="store_true")
    a = ap.parse_args()

    system = platform.system()
    table = {
        "Linux":   (linux_install, linux_uninstall, linux_status),
        "Darwin":  (mac_install, mac_uninstall, mac_status),
        "Windows": (win_install, win_uninstall, win_status),
    }
    if system not in table:
        print(f"Unsupported platform: {system}")
        print("Start it manually with:  " + " ".join(args_for(a.agent)))
        return 1

    install, uninstall, status = table[system]
    if a.uninstall:
        return uninstall()
    if a.status:
        return status()

    print(f"Installing PhantomGuard as a {system} background service…")
    print(f"  project: {ROOT}")
    print(f"  python:  {PY}")
    print(f"  mode:    {'agent only' if a.agent else 'agent + dashboard'}\n")
    rc = install(a.agent)
    if rc == 0 and not a.agent:
        print("\nDashboard will be at http://127.0.0.1:8000 once it starts.")
    print("\nReminder: watchers are opt-in. Enable the ones you want in "
          "Settings → the agent only monitors what you switch on.")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
