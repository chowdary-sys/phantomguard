"""
PhantomGuard - 24/7 watchers.

Each watcher is an independently opt-in background thread. All of them feed the
same scanner, so a threat found by any of them lands in the same dashboard,
history and learning loop.

  ClipboardWatcher - scans text the moment it is copied. This is the one that
                     catches a scam SMS or WhatsApp message the instant the user
                     copies it to "check with someone", which is exactly when
                     they are most likely to fall for it.
  FolderWatcher    - scans new files appearing in watched folders (Downloads,
                     call-recording folders, screenshots). Audio and video are
                     routed to the deepfake layers automatically.
  InboxWatcher     - polls an IMAP mailbox and scans new mail as it arrives.

Privacy: content is analysed in-process on this device and stored only in the
local SQLite file. Nothing is transmitted anywhere.
"""
from __future__ import annotations

import email
import email.policy
import hashlib
import os
import threading
import time
from typing import Any

from learning import store

from .bus import bus
from .scanner import modality_for, owner_user_id, scan, scan_file


class BaseWatcher(threading.Thread):
    name_key = "base"
    label = "Watcher"
    daemon = True

    def __init__(self, config: dict[str, Any] | None = None):
        super().__init__(name=f"pg-{self.name_key}")
        self.config = config or {}
        self._stop = threading.Event()
        self.started_at: float | None = None
        self.last_activity: float | None = None
        self.items_scanned = 0
        self.threats_found = 0
        self.error: str | None = None

    # -- lifecycle --------------------------------------------------------
    def run(self) -> None:
        self.started_at = time.time()
        store.record_event("watcher_start", f"{self.label} started",
                           watcher=self.name_key)
        bus.publish("watcher", {"watcher": self.name_key, "state": "running"})
        try:
            self.loop()
        except Exception as exc:
            self.error = str(exc)[:300]
            store.record_event("watcher_error", f"{self.label} stopped: {exc}",
                               watcher=self.name_key, severity="warning")
            bus.publish("watcher", {"watcher": self.name_key, "state": "error",
                                    "error": self.error})

    def loop(self) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

    def stop(self) -> None:
        was_running = self.is_alive() and not self._stop.is_set()
        self._stop.set()
        if was_running:
            store.record_event("watcher_stop", f"{self.label} stopped",
                               watcher=self.name_key)

    def sleep(self, seconds: float) -> bool:
        """Returns True when it is time to shut down."""
        return self._stop.wait(seconds)

    # -- reporting --------------------------------------------------------
    def handle_result(self, result: dict | None) -> None:
        if not result:
            return
        self.items_scanned += 1
        self.last_activity = time.time()
        if (result.get("fusion") or {}).get("level") in ("high", "medium"):
            self.threats_found += 1

    def status(self) -> dict:
        return {
            "key": self.name_key,
            "label": self.label,
            "running": self.is_alive() and not self._stop.is_set(),
            "started_at": self.started_at,
            "uptime_sec": int(time.time() - self.started_at) if self.started_at else 0,
            "items_scanned": self.items_scanned,
            "threats_found": self.threats_found,
            "last_activity": self.last_activity,
            "error": self.error,
            "config": self.public_config(),
        }

    def public_config(self) -> dict:
        return {k: v for k, v in self.config.items()
                if "pass" not in k.lower() and "token" not in k.lower()}


# --------------------------------------------------------------------------
class ClipboardWatcher(BaseWatcher):
    name_key = "clipboard"
    label = "Clipboard Guard"

    MIN_LEN = 40
    MAX_LEN = 12000

    def __init__(self, config=None):
        super().__init__(config)
        self.interval = float(self.config.get("interval_sec", 1.5))
        self._seen: set[str] = set()
        self._reader = None

    def _get_reader(self):
        try:
            import pyperclip  # type: ignore
            pyperclip.paste()
            return pyperclip.paste
        except Exception:
            pass
        try:
            import tkinter  # type: ignore
            root = tkinter.Tk()
            root.withdraw()

            def read() -> str:
                try:
                    root.update()
                    return root.clipboard_get()
                except Exception:
                    return ""
            return read
        except Exception:
            pass
        import shutil
        import subprocess
        for cmd in (["pbpaste"], ["wl-paste", "-n"], ["xclip", "-o", "-selection", "clipboard"],
                    ["xsel", "-b", "-o"]):
            if shutil.which(cmd[0]):
                def read(c=cmd) -> str:
                    try:
                        r = subprocess.run(c, capture_output=True, timeout=5)
                        return r.stdout.decode("utf-8", errors="replace")
                    except Exception:
                        return ""
                return read
        return None

    def loop(self) -> None:
        self._reader = self._get_reader()
        if self._reader is None:
            raise RuntimeError(
                "No clipboard backend available. Install pyperclip "
                "(pip install pyperclip), or xclip/wl-clipboard on Linux."
            )
        last = ""
        while not self.sleep(self.interval):
            try:
                content = self._reader() or ""
            except Exception:
                continue
            if content == last:
                continue
            last = content
            text = content.strip()
            if not (self.MIN_LEN <= len(text) <= self.MAX_LEN):
                continue
            digest = hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest()
            if digest in self._seen:
                continue
            self._seen.add(digest)
            if len(self._seen) > 400:
                self._seen = set(list(self._seen)[-200:])
            try:
                result = scan(text=text, source="clipboard",
                              user_id=owner_user_id(),
                              title="Clipboard: " + text[:60].replace("\n", " "))
                self.handle_result(result)
            except Exception as exc:
                store.record_event("watcher_error", f"Clipboard scan failed: {exc}",
                                   watcher=self.name_key, severity="warning")


# --------------------------------------------------------------------------
class FolderWatcher(BaseWatcher):
    name_key = "folder"
    label = "Folder Guard"

    def __init__(self, config=None):
        super().__init__(config)
        self.paths: list[str] = [os.path.expanduser(p)
                                 for p in self.config.get("paths", [])]
        self.interval = float(self.config.get("interval_sec", 5.0))
        self.max_mb = float(self.config.get("max_file_mb", 120))
        self._known: dict[str, tuple[int, int]] = {}
        self._content_hashes: dict[str, str] = {}
        self._primed = False

    @staticmethod
    def _content_hash(path: str) -> str:
        digest = hashlib.sha256()
        with open(path, "rb") as source:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def _iter_files(self):
        for root_path in self.paths:
            if not os.path.isdir(root_path):
                continue
            for dirpath, dirnames, filenames in os.walk(root_path):
                dirnames[:] = [d for d in dirnames
                               if not d.startswith(".") and d not in
                               {"node_modules", "__pycache__", "venv", ".git"}]
                depth = dirpath[len(root_path):].count(os.sep)
                if depth >= 3:
                    dirnames[:] = []
                for fn in filenames:
                    if fn.startswith((".", "~$")) or fn.endswith((".part", ".crdownload", ".tmp")):
                        continue
                    yield os.path.join(dirpath, fn)

    def loop(self) -> None:
        if not self.paths:
            raise RuntimeError("No folders configured to watch.")
        while not self.sleep(self.interval):
            for path in self._iter_files():
                try:
                    st = os.stat(path)
                except OSError:
                    continue
                prev = self._known.get(path)
                signature = (st.st_mtime_ns, st.st_size)
                self._known[path] = signature
                if not self._primed or prev == signature:
                    continue
                if st.st_size > self.max_mb * 1e6 or st.st_size < 32:
                    continue
                if modality_for(path) is None:
                    continue
                # wait for the write to settle before reading
                time.sleep(1.0)
                try:
                    current = os.stat(path)
                    if (current.st_mtime_ns, current.st_size) != signature:
                        self._known[path] = (current.st_mtime_ns, current.st_size)
                        continue
                except OSError:
                    continue
                try:
                    digest = self._content_hash(path)
                    current = os.stat(path)
                except OSError:
                    continue
                if (current.st_mtime_ns, current.st_size) != signature:
                    self._known[path] = (current.st_mtime_ns, current.st_size)
                    continue
                if self._content_hashes.get(path) == digest:
                    continue
                bus.publish("activity", {"watcher": self.name_key,
                                         "message": f"Scanning {os.path.basename(path)}"})
                try:
                    result = scan_file(path, source="folder", user_id=owner_user_id())
                    self._content_hashes[path] = digest
                    self.handle_result(result)
                except Exception as exc:
                    store.record_event("watcher_error",
                                       f"Folder scan failed for {os.path.basename(path)}: {exc}",
                                       watcher=self.name_key, severity="warning")
            self._primed = True

    def public_config(self) -> dict:
        return {"paths": self.paths, "interval_sec": self.interval,
                "max_file_mb": self.max_mb}


# --------------------------------------------------------------------------
class InboxWatcher(BaseWatcher):
    name_key = "email"
    label = "Inbox Guard"

    def __init__(self, config=None):
        super().__init__(config)
        self.host = self.config.get("host", "")
        self.port = int(self.config.get("port", 993))
        self.user = self.config.get("user", "")
        self.password = self.config.get("password", "")
        self.folder = self.config.get("folder", "INBOX")
        self.interval = float(self.config.get("interval_sec", 120))
        self.ssl = bool(self.config.get("ssl", True))
        self._seen: set[str] = set()

    def _connect(self):
        import imaplib
        cls = imaplib.IMAP4_SSL if self.ssl else imaplib.IMAP4
        conn = cls(self.host, self.port)
        conn.login(self.user, self.password)
        conn.select(self.folder)
        return conn

    def loop(self) -> None:
        if not (self.host and self.user and self.password):
            raise RuntimeError("Inbox Guard needs host, user and password.")
        first_pass = True
        while not self._stop.is_set():
            try:
                conn = self._connect()
                typ, data = conn.search(None, "UNSEEN")
                ids = data[0].split() if typ == "OK" and data and data[0] else []
                if first_pass:
                    ids = ids[-10:]     # don't stampede on an old backlog
                for msg_id in ids:
                    if self._stop.is_set():
                        break
                    key = msg_id.decode()
                    if key in self._seen:
                        continue
                    self._seen.add(key)
                    typ, raw = conn.fetch(msg_id, "(BODY.PEEK[])")
                    if typ != "OK" or not raw or not raw[0]:
                        continue
                    msg = email.message_from_bytes(raw[0][1], policy=email.policy.default)
                    subject = str(msg.get("Subject", "(no subject)"))
                    sender = str(msg.get("From", "unknown"))
                    body = ""
                    try:
                        part = msg.get_body(preferencelist=("plain", "html"))
                        if part:
                            body = part.get_content()
                    except Exception:
                        body = str(msg.get_payload())
                    text = f"From: {sender}\nSubject: {subject}\n\n{body}"[:20000]
                    if len(text.strip()) < 40:
                        continue
                    bus.publish("activity", {"watcher": self.name_key,
                                             "message": f"Scanning mail: {subject[:50]}"})
                    self.handle_result(
                        scan(text=text, source="email", user_id=owner_user_id(),
                             title=f"{subject[:70]} — {sender[:40]}")
                    )
                conn.logout()
                self.error = None
            except Exception as exc:
                self.error = str(exc)[:200]
                store.record_event("watcher_error", f"Inbox Guard: {exc}",
                                   watcher=self.name_key, severity="warning")
            first_pass = False
            if self.sleep(self.interval):
                return

    def public_config(self) -> dict:
        return {"host": self.host, "port": self.port, "user": self.user,
                "folder": self.folder, "interval_sec": self.interval, "ssl": self.ssl}


WATCHER_TYPES: dict[str, type[BaseWatcher]] = {
    ClipboardWatcher.name_key: ClipboardWatcher,
    FolderWatcher.name_key: FolderWatcher,
    InboxWatcher.name_key: InboxWatcher,
}
