"""
PhantomGuard - protection agent.

Owns the watcher threads and the continuous-learning scheduler, and exposes a
single status object for the dashboard's live view. The API starts one of these
at boot; the same class also runs standalone as a headless daemon via
`python -m monitor.agent`, which is what the autostart service units use.
"""
from __future__ import annotations

import os
import platform
import threading
import time
from typing import Any

from learning import store
from learning.trainer import LearningScheduler

from .bus import bus
from .watchers import WATCHER_TYPES, BaseWatcher

DEFAULT_CONFIG: dict[str, Any] = {
    "clipboard": {"enabled": False, "interval_sec": 1.5},
    "folder": {
        "enabled": False,
        "paths": ["~/Downloads"],
        "interval_sec": 5.0,
        "max_file_mb": 120,
    },
    "email": {
        # no "password" key: the IMAP password lives encrypted in the vault
        "enabled": False, "host": "", "port": 993, "user": "",
        "folder": "INBOX", "interval_sec": 120, "ssl": True,
    },
    "learning": {"enabled": True, "interval_hours": 24},
    "notifications": True,
}

SETTINGS_KEY = "monitor_config"


def load_config() -> dict[str, Any]:
    saved = store.get_setting(SETTINGS_KEY) or {}
    cfg: dict[str, Any] = {}
    for key, default in DEFAULT_CONFIG.items():
        if isinstance(default, dict):
            merged = dict(default)
            merged.update(saved.get(key) or {})
            cfg[key] = merged
        else:
            cfg[key] = saved.get(key, default)
    return cfg


def save_config(cfg: dict[str, Any], user_id: str | None = None) -> dict[str, Any]:
    """Persist configuration. The IMAP password never goes into the settings
    row — it is encrypted in the vault and only pulled back out when the
    watcher actually connects."""
    current = load_config()
    for key, value in (cfg or {}).items():
        if key not in DEFAULT_CONFIG:
            continue
        if isinstance(DEFAULT_CONFIG[key], dict) and isinstance(value, dict):
            if key == "email":
                value = dict(value)
                pw = value.pop("password", None)
                # "********" is the masked placeholder the UI sends back untouched
                if pw not in (None, "", "********") and user_id:
                    try:
                        from assistant import vault
                        vault.save_imap_password(user_id, pw)
                    except Exception as exc:
                        print(f"[agent] could not store the IMAP password: {exc}")
            current[key].update(value)
        else:
            current[key] = value
    current["email"].pop("password", None)
    store.set_setting(SETTINGS_KEY, current)
    return current


class ProtectionAgent:
    def __init__(self):
        self.watchers: dict[str, BaseWatcher] = {}
        self.learning: LearningScheduler | None = None
        self.started_at: float | None = None
        self._lock = threading.Lock()
        self.config = load_config()

    # -- lifecycle --------------------------------------------------------
    def start(self, user_id: str | None = None) -> dict:
        with self._lock:
            self.config = load_config()
            self.started_at = self.started_at or time.time()
            os.environ["PG_NOTIFY"] = "1" if self.config.get("notifications", True) else "0"

            for key, cls in WATCHER_TYPES.items():
                wcfg = dict(self.config.get(key, {}))
                if key == "email":
                    from assistant import vault
                    from auth import service as auth

                    credential_user_id = user_id
                    if credential_user_id is None:
                        owner = auth.consent_owner()
                        credential_user_id = owner["id"] if owner else None
                    wcfg["password"] = (
                        vault.imap_password(credential_user_id)
                        if credential_user_id else None
                    ) or ""
                    if wcfg.get("enabled") and not wcfg["password"]:
                        wcfg["enabled"] = False
                        store.record_event(
                            "watcher_error",
                            "Inbox Guard needs an IMAP app password before it can start.",
                            watcher=key,
                            severity="warning",
                        )
                want = bool(wcfg.get("enabled"))
                alive = key in self.watchers and self.watchers[key].is_alive()
                if want and not alive:
                    w = cls(wcfg)
                    self.watchers[key] = w
                    w.start()
                elif not want and alive:
                    self.watchers[key].stop()
                    self.watchers.pop(key, None)

            lcfg = self.config.get("learning", {})
            if lcfg.get("enabled", True):
                if self.learning is None or not self.learning.is_alive():
                    self.learning = LearningScheduler(
                        interval_hours=float(lcfg.get("interval_hours", 24))
                    )
                    self.learning.start()
            elif self.learning is not None:
                self.learning.stop()
                self.learning = None

        store.record_event("agent", "Protection agent configuration applied",
                           severity="info",
                           data={"active": list(self.watchers.keys())})
        bus.publish("agent", {"state": "running", "watchers": list(self.watchers.keys())})
        return self.status()

    def stop(self) -> None:
        with self._lock:
            for w in self.watchers.values():
                w.stop()
            self.watchers.clear()
            if self.learning:
                self.learning.stop()
                self.learning = None
        bus.publish("agent", {"state": "stopped"})
        store.record_event("agent", "Protection agent stopped", severity="info")

    def stop_watchers(self) -> dict:
        """Stop continuous monitoring without stopping background learning."""
        with self._lock:
            for watcher in self.watchers.values():
                watcher.stop()
            self.watchers.clear()
        bus.publish("agent", {"state": "monitoring_stopped"})
        store.record_event("agent", "24/7 monitoring stopped", severity="info")
        return self.status()

    def apply_config(self, cfg: dict, user_id: str | None = None) -> dict:
        self.config = save_config(cfg, user_id)
        # restart affected watchers so new settings take effect immediately
        with self._lock:
            for key in list(self.watchers):
                if key in (cfg or {}):
                    self.watchers[key].stop()
                    self.watchers.pop(key, None)
        return self.start(user_id)

    # -- reporting --------------------------------------------------------
    def status(self) -> dict:
        watchers = []
        for key, cls in WATCHER_TYPES.items():
            w = self.watchers.get(key)
            if w:
                watchers.append(w.status())
            else:
                watchers.append({
                    "key": key, "label": cls.label, "running": False,
                    "items_scanned": 0, "threats_found": 0, "error": None,
                    "config": {k: v for k, v in (self.config.get(key) or {}).items()
                               if k != "password"},
                })
        active = [w for w in watchers if w["running"]]
        return {
            "protected": bool(active),
            "started_at": self.started_at,
            "uptime_sec": int(time.time() - self.started_at) if self.started_at else 0,
            "watchers": watchers,
            "active_watchers": len(active),
            "items_scanned": sum(w["items_scanned"] for w in watchers),
            "threats_found": sum(w["threats_found"] for w in watchers),
            "learning": self.learning.status() if self.learning else {"running": False},
            "notifications": self.config.get("notifications", True),
            "subscribers": bus.subscriber_count,
            "host": {"platform": platform.system(), "release": platform.release(),
                     "python": platform.python_version(), "node": platform.node()},
        }


_agent: ProtectionAgent | None = None


def get_agent() -> ProtectionAgent:
    global _agent
    if _agent is None:
        _agent = ProtectionAgent()
    return _agent


def main() -> int:
    """Headless daemon entry point used by the autostart service units."""
    import signal
    import sys

    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    agent = get_agent()
    agent.start()
    print("PhantomGuard protection agent running. Ctrl-C to stop.")
    print(f"  watchers: {[w['key'] for w in agent.status()['watchers'] if w['running']]}")

    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, lambda *_: stop.set())
        except Exception:
            pass
    try:
        while not stop.wait(5):
            pass
    finally:
        agent.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
