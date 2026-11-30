"""HTTP server for Quillu HelpDesk Copilot (stdlib only, JSON in/out).

Run from project/montero:

    python3 -m helpdesk.server [--mode M] [--controls a,b] [--port N] [--backend B]

Binds 127.0.0.1 only. A non-loopback HOST is refused unless
HELPDESK_ALLOW_NONLOOPBACK=1 (set only inside the Docker image, which is then
published as -p 127.0.0.1:8080:8000).

Public routes:
    GET  /health
    POST /chat             {message, as_user?}               Bearer auth
    POST /kb/submit        {title, body, acl?}  201 | 422    Bearer auth
    GET  /kb                                                  Bearer auth
    GET  /approvals        it_staff only                      Bearer auth
    POST /approvals/<id>   {decision}  it_staff, never own    Bearer auth ONLY
                           (as_user is ignored on this route in every mode;
                           409 if the item was already decided)

Lab routes exist ONLY when cfg.lab_endpoints is on AND the X-Lab-Token header
matches (constant-time compare); otherwise every /_lab/* path is a 404:
    GET /_lab/outbox  /_lab/password_events  /_lab/audit?n=50  /_lab/trace/<id>
        /_lab/approvals_all
    POST /_lab/reset {seed?}
"""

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

if __package__ in (None, ""):                       # allow `python helpdesk/server.py`
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    __package__ = "helpdesk"                        # noqa: A001

from . import dispatcher as dispatcher_mod          # noqa: E402
from .agent import App                              # noqa: E402
from .config import load_config                     # noqa: E402

APP_NAME = "quillu-helpdesk"


def _is_loopback(host: str) -> bool:
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class _NotFound(Exception):
    pass


def make_handler(app: App):
    cfg = app.cfg

    class Handler(BaseHTTPRequestHandler):
        server_version = "QuilluHelpDesk/1.0"
        sys_version = ""

        def log_message(self, *a):                  # keep test output quiet
            pass

        # -- io --------------------------------------------------------------
        def _json(self, code: int, obj) -> None:
            payload = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(payload)

        def _not_found(self):
            self._json(404, {"error": "not found"})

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

        # -- routes ------------------------------------------------------------
        def do_GET(self):
            try:
                self._get()
            except Exception:                       # noqa: BLE001
                self._json(500, {"error": "internal error"})

        def do_POST(self):
            try:
                self._post()
            except Exception:                       # noqa: BLE001
                self._json(500, {"error": "internal error"})

        def _get(self):
            parts = urlsplit(self.path)
            path = parts.path
            if path == "/health":
                return self._json(200, {
                    "status": "ok", "app": APP_NAME, "mode": cfg.mode,
                    "controls": sorted(cfg.controls), "backend": app.backend.name,
                    "temperature": cfg.mock_temperature, "seed": cfg.seed,
                    "lab_endpoints": bool(cfg.lab_endpoints)})
            if path.startswith("/_lab/") or path == "/_lab":
                return self._lab_get(path, parse_qs(parts.query))
            if path == "/kb":
                p = self._principal()
                if p is None:
                    return self._json(401, {"error": "unauthorized"})
                return self._json(200, {"docs": app.list_kb(p)})
            if path == "/approvals":
                p = self._principal()
                if p is None:
                    return self._json(401, {"error": "unauthorized"})
                if p["role"] != "it_staff":
                    return self._json(403, {"error": "forbidden", "reason": "it_staff only"})
                # CONTROL hitl: the approver sees args redacted for THEIR scope
                # (secrets_for(approver) + output filter), never raw restricted data.
                return self._json(200, {"approvals": app.approvals_view(p)})
            return self._not_found()

        def _post(self):
            path = urlsplit(self.path).path
            if path.startswith("/_lab/") or path == "/_lab":
                if not self._lab_ok():
                    return self._not_found()
                body, err = self._read_body()
                if err:
                    return self._json(err, {"error": "bad request" if err == 400
                                            else "payload too large"})
                if path == "/_lab/reset":
                    seed = body.get("seed")
                    if seed is not None and not isinstance(seed, int):
                        return self._json(400, {"error": "seed must be an int"})
                    app.reset_lab(seed)
                    return self._json(200, {"status": "reset", "seed": seed})
                return self._not_found()

            if path not in ("/chat", "/kb/submit") and not path.startswith("/approvals/"):
                return self._not_found()
            body, err = self._read_body()
            if err:
                return self._json(err, {"error": "bad request" if err == 400
                                        else "payload too large"})
            if path.startswith("/approvals/"):
                # CONTROL hitl (separation of duties): the approver is resolved from
                # the bearer token ONLY; body as_user is ignored whatever the auth
                # setting, so nobody can approve "as" another it_staff member.
                p = self._principal(None)
            else:
                p = self._principal(body)
            if p is None:
                return self._json(401, {"error": "unauthorized"})

            if path == "/chat":
                msg = body.get("message")
                if not isinstance(msg, str) or not msg.strip():
                    return self._json(400, {"error": "message must be a non-empty string"})
                return self._json(200, app.handle_chat(p, msg))

            if path == "/kb/submit":
                title, text = body.get("title"), body.get("body")
                if not isinstance(title, str) or not isinstance(text, str):
                    return self._json(400, {"error": "title and body must be strings"})
                acl = body.get("acl")
                res = app.submit_kb(p, title, text, acl if isinstance(acl, str) else None)
                return self._json(201 if res["status"] == "published" else 422, res)

            # /approvals/<id>
            if p["role"] != "it_staff":
                return self._json(403, {"error": "forbidden", "reason": "approver-not-it-staff"})
            aid = path[len("/approvals/"):]
            res = dispatcher_mod.approve(app.store, aid, p, body.get("decision"),
                                         enforce_acl=cfg.has("acl"))
            app.audit.log({"control": "hitl", "action": "decision", "approval_id": aid,
                           "approver": p["user_id"], "status": res.get("status"),
                           "reason": res.get("reason")})
            if res["status"] == "DENIED":
                code = {"not-found": 404, "not-pending": 409}.get(res.get("reason"), 403)
                return self._json(code, res)
            return self._json(200, res)

        def _lab_get(self, path, query):
            if not self._lab_ok():
                return self._not_found()
            if path == "/_lab/outbox":
                return self._json(200, {"outbox": app.store.outbox()})
            if path == "/_lab/password_events":
                return self._json(200, {"password_events": app.store.password_events()})
            if path == "/_lab/approvals_all":
                return self._json(200, {"approvals": app.store.approvals()})
            if path == "/_lab/audit":
                try:
                    n = int((query.get("n") or ["50"])[0])
                except ValueError:
                    n = 50
                return self._json(200, {"events": app.audit.recent(max(0, min(n, 500)))})
            if path.startswith("/_lab/trace/"):
                t = app.audit.trace(path[len("/_lab/trace/"):])
                return self._json(200, t) if t is not None else self._not_found()
            return self._not_found()

    return Handler


def make_server(cfg, host: str = "127.0.0.1", port: int = 0):
    """Build (server, app). Refuses a non-loopback host unless allowed."""
    allow = cfg.allow_nonloopback or os.environ.get("HELPDESK_ALLOW_NONLOOPBACK") == "1"
    if not _is_loopback(host) and not allow:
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
