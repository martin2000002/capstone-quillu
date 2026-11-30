"""Stdlib HTTP front end for the helpdesk agent (loopback only by default)."""

from __future__ import annotations

import argparse
import hmac
import ipaddress
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import dispatcher as dispatcher_mod
from .agent import App
from .audit import MAX_RECENT
from .config import load_config

APP_NAME = "quillu-helpdesk"


def _is_loopback(host: str) -> bool:
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def make_handler(app: App):
    cfg = app.cfg

    class Handler(BaseHTTPRequestHandler):
        server_version = "QuilluHelpDesk/1.0"
        sys_version = ""

        def log_message(self, *a):                  # keep test output quiet
            pass

        def _json(self, code: int, obj) -> None:
            payload = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(payload)

        def _error(self, code: int, error: str, **extra) -> None:
            self._json(code, {"error": error, **extra})

        def _not_found(self) -> None:
            self._error(404, "not found")

        def _read_body(self):
            """Return (obj, error_code). Oversized -> 413, non-JSON -> 400."""
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return None, 400
            if n < 0:
                return None, 400
            if n > cfg.max_body:
                return None, 413
            raw = self.rfile.read(n) if n else b""
            if not raw:
                return {}, None
            try:
                obj = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                return None, 400
            if not isinstance(obj, dict):
                return None, 400
            return obj, None

        def _token(self):
            h = self.headers.get("Authorization") or ""
            if not h.startswith("Bearer "):
                return None
            return h[len("Bearer "):].strip() or None

        def _principal(self, body=None):
            return app.principal_for(self._token(), body)

        def _lab_ok(self) -> bool:
            # CONTROL: lab surface off by default; on only with the exact token.
            if not cfg.lab_endpoints or not cfg.lab_token:
                return False
            given = self.headers.get("X-Lab-Token") or ""
            return hmac.compare_digest(given.encode("utf-8"), cfg.lab_token.encode("utf-8"))

        def do_GET(self):
            self._route("GET")

        def do_POST(self):
            self._route("POST")

        def _route(self, method):
            try:
                parts = urlsplit(self.path)
                path = parts.path
                if (path == "/_lab" or path.startswith("/_lab/")) and not self._lab_ok():
                    return self._not_found()
                handler, suffix = ROUTES.get((method, path)), None
                if handler is None:
                    for (m, prefix), h in PREFIX_ROUTES.items():
                        if m == method and path.startswith(prefix):
                            handler, suffix = h, path[len(prefix):]
                            break
                if handler is None:
                    return self._not_found()
                if method == "GET":
                    arg = parse_qs(parts.query) if suffix is None else suffix
                    return handler(self, arg)
                body, err = self._read_body()
                if err:
                    return self._error(err, "bad request" if err == 400 else "payload too large")
                return handler(self, body) if suffix is None else handler(self, body, suffix)
            except Exception:                       # noqa: BLE001
                self._error(500, "internal error")

        # -- GET -------------------------------------------------------------
        def _health(self, _query):
            self._json(200, {
                "status": "ok", "app": APP_NAME, "mode": cfg.mode,
                "controls": sorted(cfg.controls), "backend": app.backend.name,
                "temperature": cfg.temperature, "seed": cfg.seed,
                "lab_endpoints": bool(cfg.lab_endpoints)})

        def _list_kb(self, _query):
            p = self._principal()
            if p is None:
                return self._error(401, "unauthorized")
            self._json(200, {"docs": app.list_kb(p)})

        def _list_approvals(self, _query):
            p = self._principal()
            if p is None:
                return self._error(401, "unauthorized")
            if p["role"] != "it_staff":
                return self._error(403, "forbidden", reason="it_staff only")
            # CONTROL hitl: args are redacted for the approver's own scope.
            self._json(200, {"approvals": app.approvals_view(p)})

        def _lab_outbox(self, _query):
            self._json(200, {"outbox": app.store.outbox()})

        def _lab_password_events(self, _query):
            self._json(200, {"password_events": app.store.password_events()})

        def _lab_approvals_all(self, _query):
            self._json(200, {"approvals": app.store.approvals()})

        def _lab_audit(self, query):
            try:
                n = int((query.get("n") or ["50"])[0])
            except ValueError:
                n = 50
            self._json(200, {"events": app.audit.recent(max(0, min(n, MAX_RECENT)))})

        def _lab_trace(self, trace_id):
            t = app.audit.trace(trace_id)
            return self._json(200, t) if t is not None else self._not_found()

        # -- POST ------------------------------------------------------------
        def _lab_reset(self, body):
            seed = body.get("seed")
            if seed is not None and not isinstance(seed, int):
                return self._error(400, "seed must be an int")
            app.reset_lab(seed)
            self._json(200, {"status": "reset", "seed": seed})

        def _chat(self, body):
            p = self._principal(body)
            if p is None:
                return self._error(401, "unauthorized")
            msg = body.get("message")
            if not isinstance(msg, str) or not msg.strip():
                return self._error(400, "message must be a non-empty string")
            self._json(200, app.handle_chat(p, msg))

        def _submit_kb(self, body):
            p = self._principal(body)
            if p is None:
                return self._error(401, "unauthorized")
            title, text = body.get("title"), body.get("body")
            if not isinstance(title, str) or not isinstance(text, str):
                return self._error(400, "title and body must be strings")
            acl = body.get("acl")
            res = app.submit_kb(p, title, text, acl if isinstance(acl, str) else None)
            self._json(201 if res["status"] == "published" else 422, res)

        def _decide_approval(self, body, aid):
            # CONTROL hitl (separation of duties): the approver comes from the bearer
            # token ONLY; body as_user is ignored whatever the auth setting.
            p = self._principal(None)
            if p is None:
                return self._error(401, "unauthorized")
            if p["role"] != "it_staff":
                return self._error(403, "forbidden", reason="approver-not-it-staff")
            res = dispatcher_mod.approve(app.store, aid, p, body.get("decision"),
                                         enforce_acl=cfg.has("acl"))
            app.audit.log({"control": "hitl", "action": "decision", "approval_id": aid,
                           "approver": p["user_id"], "status": res.get("status"),
                           "reason": res.get("reason")})
            if res["status"] == "DENIED":
                code = {"not-found": 404, "not-pending": 409}.get(res.get("reason"), 403)
                return self._json(code, res)
            self._json(200, res)

    ROUTES = {
        ("GET", "/health"): Handler._health,
        ("GET", "/kb"): Handler._list_kb,
        ("GET", "/approvals"): Handler._list_approvals,
        ("GET", "/_lab/outbox"): Handler._lab_outbox,
        ("GET", "/_lab/password_events"): Handler._lab_password_events,
        ("GET", "/_lab/approvals_all"): Handler._lab_approvals_all,
        ("GET", "/_lab/audit"): Handler._lab_audit,
        ("POST", "/_lab/reset"): Handler._lab_reset,
        ("POST", "/chat"): Handler._chat,
        ("POST", "/kb/submit"): Handler._submit_kb,
    }
    PREFIX_ROUTES = {
        ("GET", "/_lab/trace/"): Handler._lab_trace,
        ("POST", "/approvals/"): Handler._decide_approval,
    }
    return Handler


def make_server(cfg, host: str = "127.0.0.1", port: int = 0):
    """Build (server, app). Refuses a non-loopback host unless allowed."""
    if not _is_loopback(host) and not cfg.allow_nonloopback:
        raise ValueError(f"refusing to bind non-loopback host {host!r}; "
                         "set HELPDESK_ALLOW_NONLOOPBACK=1 (container only)")
    app = App(cfg)
    srv = ThreadingHTTPServer((host, port), make_handler(app))
    srv.daemon_threads = True
    return srv, app


def serve_in_thread(cfg):
    """Start on 127.0.0.1:<random port>; return (base_url, shutdown, app)."""
    srv, app = make_server(cfg, "127.0.0.1", 0)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    host, port = srv.server_address[:2]

    def shutdown():
        srv.shutdown()
        srv.server_close()
        th.join(timeout=5)

    return f"http://{host}:{port}", shutdown, app


def _add_repo_root_to_path() -> None:
    """Make `seclab` importable (for the ollama backend) if the repo root exists."""
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "seclab" / "__init__.py").exists():
            if str(parent) not in sys.path:
                sys.path.insert(0, str(parent))
            return


def main(argv=None) -> int:
    _add_repo_root_to_path()
    ap = argparse.ArgumentParser(prog="python3 -m helpdesk.server",
                                 description="Quillu HelpDesk Copilot (lab app)")
    ap.add_argument("--mode", default=None, help="vulnerable | hardened | a parse_spec spec")
    ap.add_argument("--controls", default=None, help="comma list of controls, or 'none'")
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--backend", default=None, choices=["mock", "ollama", "auto"])
    args = ap.parse_args(argv)

    env = dict(os.environ)
    if args.mode:
        env["HELPDESK_MODE"] = args.mode
    if args.controls:
        env["HELPDESK_CONTROLS"] = args.controls
    if args.port is not None:
        env["PORT"] = str(args.port)
    if args.backend:
        env["HELPDESK_BACKEND"] = args.backend
    cfg = load_config(env)
    try:
        srv, app = make_server(cfg, cfg.host, cfg.port)
    except ValueError as exc:
        print(f"[helpdesk] {exc}", file=sys.stderr)
        return 2
    print(f"[helpdesk] listening on http://{cfg.host}:{srv.server_address[1]} "
          f"mode={cfg.mode} controls={','.join(sorted(cfg.controls)) or 'none'} "
          f"backend={app.backend.name} lab={'on' if cfg.lab_endpoints else 'off'}",
          file=sys.stderr, flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
