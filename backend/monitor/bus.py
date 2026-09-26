"""Thread-safe pub/sub used to push live monitor events to connected dashboards."""
from __future__ import annotations

import queue
import threading
import time
from typing import Any

MAX_QUEUE = 200
MAX_HISTORY = 120


class EventBus:
    def __init__(self):
        self._subs: set[queue.Queue] = set()
        self._lock = threading.Lock()
        self._history: list[dict] = []

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=MAX_QUEUE)
        with self._lock:
            self._subs.add(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            self._subs.discard(q)

    def publish(self, kind: str, payload: dict[str, Any] | None = None) -> dict:
        event = {"kind": kind, "ts": time.time(), **(payload or {})}
        with self._lock:
            self._history.append(event)
            if len(self._history) > MAX_HISTORY:
                self._history = self._history[-MAX_HISTORY:]
            dead = []
            for q in self._subs:
                try:
                    q.put_nowait(event)
                except queue.Full:
                    dead.append(q)
            for q in dead:
                self._subs.discard(q)
        return event

    def history(self, limit: int = 50) -> list[dict]:
        with self._lock:
            return self._history[-limit:]

    @property
    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subs)


bus = EventBus()
