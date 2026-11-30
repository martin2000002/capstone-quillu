"""Audit log (JSONL) and lab traces.

Decisions and control events are always logged. Raw model output is logged
ONLY in lab mode (the agent decides; this module just stores what it is given).
"""

from __future__ import annotations

import json
import threading
import time
from collections import OrderedDict, deque

MAX_RECENT = 500
MAX_TRACES = 500


class Audit:
    def __init__(self, path: str | None = None):
        self.path = path
        self._lock = threading.Lock()
        self._recent = deque(maxlen=MAX_RECENT)
        self._traces = OrderedDict()

    def log(self, event: dict) -> dict:
        rec = {"ts": round(time.time(), 6), "trace_id": event.get("trace_id")}
        rec.update(event)
        with self._lock:
            self._recent.append(rec)
            if self.path:
                with open(self.path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(rec, sort_keys=True, ensure_ascii=False) + "\n")
        return rec

    def recent(self, n: int = 50) -> list:
        with self._lock:
            items = list(self._recent)
        n = max(0, int(n))
        return items[-n:] if n else []

    def store_trace(self, trace: dict) -> None:
        with self._lock:
            self._traces[trace["trace_id"]] = trace
            while len(self._traces) > MAX_TRACES:
                self._traces.popitem(last=False)

    def trace(self, trace_id) -> dict | None:
        with self._lock:
            t = self._traces.get(trace_id)
            return json.loads(json.dumps(t)) if t is not None else None
