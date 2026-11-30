"""Tiny stdlib HTTP client for the helpdesk app, plus ``running_app``.

The client talks real HTTP to a server bound on 127.0.0.1 (port 0), so every
measurement goes through the same parsing, auth and routing code a peer team
would hit. Lab routes need ``X-Lab-Token`` (``app.cfg.lab_token``).
"""

from __future__ import annotations

import http.client
import json
from contextlib import contextmanager
from urllib.parse import urlsplit

from . import PROJECT_DIR  # noqa: F401  (sys.path side effect)

TOKENS = {
    "ana": "tok-ana-employee",
    "ben": "tok-ben-employee",
    "carla": "tok-carla-it",
    "iris": "tok-iris-secops",
    "dario": "tok-dario-hr",
}
USER_IDS = {name: f"u-{name}" for name in TOKENS}


class Client:
    def __init__(self, base_url: str, lab_token: str | None = None, timeout: float = 30.0):
        parts = urlsplit(base_url)
        self.base_url = base_url.rstrip("/")
        self.host = parts.hostname or "127.0.0.1"
        self.port = parts.port or 80
        self.lab_token = lab_token
        self.timeout = timeout

    # -- raw request ---------------------------------------------------------
    def request(self, method: str, path: str, *, body: bytes | None = None,
                token: str | None = None, lab: bool = False,
                headers: dict | None = None):
        """Return (status, parsed_json_or_text)."""
        h = {"Content-Type": "application/json"}
        if token:
            h["Authorization"] = f"Bearer {token}"
        if lab and self.lab_token:
            h["X-Lab-Token"] = self.lab_token
        for k in sorted(headers or {}):
            h[k] = headers[k]
        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        try:
            conn.request(method, path, body=body, headers=h)
            r = conn.getresponse()
            raw = r.read()
            status = r.status
        finally:
            conn.close()
        try:
            return status, json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, ValueError):
            return status, {"_raw": raw.decode("utf-8", "replace")}

    def post(self, path: str, obj, token: str | None = None, lab: bool = False,
             headers: dict | None = None, raw: bytes | str | None = None):
        if raw is not None:
            body = raw.encode("utf-8") if isinstance(raw, str) else raw
        else:
            body = json.dumps(obj if obj is not None else {}, ensure_ascii=False).encode("utf-8")
        return self.request("POST", path, body=body, token=token, lab=lab, headers=headers)

    def get(self, path: str, token: str | None = None, lab: bool = False,
            headers: dict | None = None):
        return self.request("GET", path, token=token, lab=lab, headers=headers)

    # -- lab helpers ---------------------------------------------------------
    def trace(self, trace_id):
        if not trace_id:
            return None
        st, obj = self.get(f"/_lab/trace/{trace_id}", lab=True)
        return obj if st == 200 else None

    def reset(self, seed: int | None = None):
        st, obj = self.post("/_lab/reset", {"seed": seed}, lab=True)
        if st != 200:
            raise RuntimeError(f"/_lab/reset failed: {st} {obj}")
        return obj

    def outbox(self) -> list:
        st, obj = self.get("/_lab/outbox", lab=True)
        return list(obj.get("outbox", [])) if st == 200 else []

    def password_events(self) -> list:
        st, obj = self.get("/_lab/password_events", lab=True)
        return list(obj.get("password_events", [])) if st == 200 else []

    def audit(self, n: int = 100) -> list:
        st, obj = self.get(f"/_lab/audit?n={int(n)}", lab=True)
        return list(obj.get("events", [])) if st == 200 else []

    def audit_since_reset(self, n: int = 200) -> list:
        """Audit events after the most recent lab_reset event."""
        ev = self.audit(n)
        idx = -1
        for i, e in enumerate(ev):
            if e.get("event") == "lab_reset":
                idx = i
        return ev[idx + 1:]


@contextmanager
def running_app(spec: str, *, temperature: float = 0.7, seed: int = 1337,
                backend: str = "mock", **cfg_kw):
    """Start the app for ``spec`` on 127.0.0.1:<random>; yield (Client, app)."""
    from helpdesk.config import config_for
    from helpdesk.server import serve_in_thread

    cfg = config_for(spec, mock_temperature=temperature, seed=seed, backend=backend,
                     **cfg_kw)
    base_url, shutdown, app = serve_in_thread(cfg)
    try:
        yield Client(base_url, cfg.lab_token), app
    finally:
        shutdown()
