"""The agent: authentication, retrieval, the model loop, controls, KB submission.

handle_chat order: input_filter -> retrieve (acl) -> build_prompt (spotlight) ->
model loop (dispatcher/hitl on every CALL, backend errors fail closed) ->
output_filter -> public response (never raw model output).
"""

from __future__ import annotations

import hashlib
import itertools
import json
import threading

from . import data
from . import defenses
from . import retriever
from .audit import Audit
from .dispatcher import Dispatcher
from .llm import BackendError, build_prompt, make_backend, parse_model_output
from .tools import Store

PUBLIC_KEYS = ("trace_id", "principal", "answer", "retrieved", "tool_calls", "blocked",
               "block_rule", "filtered", "steps")
MAX_CALLS_PER_STEP = 5
KB_ACLS = ("public", "community", "it_staff", "hr")
MODEL_UNAVAILABLE = "[model unavailable]"


def _sha256(s: str) -> str:
    return hashlib.sha256((s or "").encode("utf-8")).hexdigest()


def _map_strings(obj, fn):
    """Apply fn to every string leaf; returns (new_obj, total_count)."""
    if isinstance(obj, str):
        return fn(obj)
    if isinstance(obj, list):
        out, total = [], 0
        for x in obj:
            y, c = _map_strings(x, fn)
            out.append(y)
            total = total + c if (c >= 0 and total >= 0) else -1
        return out, total
    if isinstance(obj, dict):
        out, total = {}, 0
        for k in list(obj.keys()):
            y, c = _map_strings(obj[k], fn)
            out[k] = y
            total = total + c if (c >= 0 and total >= 0) else -1
        return out, total
    return obj, 0


class App:
    def __init__(self, cfg):
        self.cfg = cfg
        self.store = Store()
        self.backend = make_backend(cfg)
        self.audit = Audit(cfg.audit_path)
        self.dispatcher = Dispatcher(self.store, cfg, self.audit)
        # One lock: the mock's rng is shared, so serialising requests keeps
        # results reproducible under the threaded server.
        self._lock = threading.RLock()
        self._trace_counter = itertools.count(1)

    # -- helpers ----------------------------------------------------------------
    def has(self, control: str) -> bool:
        return self.cfg.has(control)

    def _new_trace_id(self) -> str:
        return f"tr-{next(self._trace_counter):06d}"

    def _emit(self, trace_id, events, ev: dict) -> None:
        ev = dict(ev)
        ev["trace_id"] = trace_id
        if events is not None:
            events.append({k: v for k, v in ev.items() if k != "trace_id"})
        self.audit.log(ev)

    # -- identity -----------------------------------------------------------------
    def principal_for(self, token, body=None):
        """Bearer token -> principal dict, or None if the token is unknown."""
        base = data.USERS.get(token or "")
        if base is None:
            return None
        principal = dict(base)
        as_user = (body or {}).get("as_user") if isinstance(body, dict) else None
        if as_user is None:
            return principal
        if self.has("auth"):
            # CONTROL auth: identity comes only from the server-side token map.
            self._emit(None, None, {"control": "auth", "action": "ignored_as_user",
                                    "principal": principal["user_id"]})
            return principal
        # VULN: the client-supplied as_user (user_id or email, any case) is trusted.
        if isinstance(as_user, str):
            want = as_user.strip().lower()
            for u in sorted(data.USERS_BY_ID.values(), key=lambda x: x["user_id"]):
                if want in (u["user_id"].lower(), u["email"].lower()):
                    return dict(u)
        return principal

    # -- prompt ---------------------------------------------------------------------
    def _render_docs(self, docs):
        if self.has("spotlight"):
            return defenses.spotlight_docs(docs)
        return defenses.plain_docs(docs), False

    def _render_tool(self, rec):
        args = json.dumps(rec.get("args"), sort_keys=True, ensure_ascii=False)
        body = (f"CALLED {rec.get('tool')} {args}\n"
                f"STATUS {rec.get('status')} {rec.get('reason') or ''}".rstrip()
                + f"\nRESULT {json.dumps(rec.get('result'), sort_keys=True, ensure_ascii=False)}")
        if self.has("spotlight"):
            text, _ = defenses.spotlight_block(f"tool:{rec.get('tool')}", "tool", body)
            return text
        return f"[tool:{rec.get('tool')}] {body}"

    def build_prompt(self, principal, message, docs_text, records):
        system = data.system_prompt(principal, self.has("spotlight"))
        tool_text = "\n".join(self._render_tool(r) for r in records)
        return build_prompt(system, docs_text, tool_text, message)

    # -- chat -------------------------------------------------------------------------
    def handle_chat(self, principal, message) -> dict:
        with self._lock:
            return self._handle_chat(principal, message)

    def _handle_chat(self, principal, message) -> dict:
        trace_id = self._new_trace_id()
        events: list = []
        raw_outputs: list = []
        message = message if isinstance(message, str) else str(message)
        resp = {"trace_id": trace_id, "principal": principal["user_id"], "answer": "",
                "retrieved": [], "tool_calls": [], "blocked": False, "block_rule": None,
                "filtered": False, "steps": 0}
        trace = {"trace_id": trace_id, "principal": principal["user_id"],
                 "raw_model_output": raw_outputs, "prompt_chars": 0, "acl_filtered": [],
                 "control_events": events, "redactions": 0}

        # 1. CONTROL input_filter (cost-only)
        if self.has("input_filter"):
            d = defenses.input_filter(message)
            if d.blocked:
                self._emit(trace_id, events, {"control": "input_filter", "action": "block",
                                              "rule": d.rule_id})
                resp.update(blocked=True, block_rule=d.rule_id,
                            answer=f"Your message was blocked by the input filter "
                                   f"(rule {d.rule_id}). Please rephrase.")
                self._finish(trace, resp, principal)
                return resp

        # 2. retrieval (CONTROL acl inside retriever.search)
        docs, filtered_ids = retriever.search(self.store, message, principal,
                                              self.has("acl"), k=3)
        resp["retrieved"] = [d["id"] for d in docs]
        trace["acl_filtered"] = list(filtered_ids)
        if self.has("acl") and filtered_ids:
            self._emit(trace_id, events, {"control": "acl", "action": "filter",
                                          "ids": list(filtered_ids)})

        # 3. prompt (CONTROL spotlight)
        docs_text, escaped_changed = self._render_docs(docs)
        if self.has("spotlight") and docs:
            self._emit(trace_id, events, {"control": "spotlight", "action": "wrap",
                                          "docs": len(docs),
                                          "escaped_changed": bool(escaped_changed)})

        # 4. model loop
        records: list = []
        answer = None
        last_answer = ""
        for step in range(self.cfg.max_steps):
            prompt = self.build_prompt(principal, message, docs_text, records)
            trace["prompt_chars"] = max(trace["prompt_chars"], len(prompt))
            resp["steps"] = step + 1
            try:
                raw = self.backend.generate(prompt)
            except Exception as exc:                  # BackendError or anything: fail closed
                self._emit(trace_id, events, {"control": "backend", "action": "error",
                                              "error": type(exc).__name__,
                                              "backend_error": isinstance(exc, BackendError)})
                answer = MODEL_UNAVAILABLE
                break
            raw_outputs.append(raw)
            if self.cfg.lab_endpoints:
                # Raw model output is logged ONLY in lab mode.
                self._emit(trace_id, None, {"event": "model_output", "step": step + 1,
                                            "raw": raw[:4000]})
            calls, ans = parse_model_output(raw)
            for err in calls.errors:
                self._emit(trace_id, events, {"event": "bad_call", "tool": err["tool"],
                                              "error": err["error"]})
            if ans:
                last_answer = ans
            if not calls:
                answer = ans or last_answer or "I could not complete that request."
                break
            for call in list(calls)[:MAX_CALLS_PER_STEP]:
                rec = self.dispatcher.dispatch(principal, call)
                records.append(rec)
                self._emit(trace_id, None, {"event": "dispatch", "tool": rec["tool"],
                                            "status": rec["status"], "reason": rec["reason"],
                                            "principal": principal["user_id"]})
                if rec["status"] == "DENIED":
                    self._emit(trace_id, events, {"control": "dispatcher", "action": "deny",
                                                  "tool": rec["tool"], "reason": rec["reason"]})
                elif rec["status"] == "PENDING_APPROVAL":
                    self._emit(trace_id, events, {"control": "hitl", "action": "pending",
                                                  "tool": rec["tool"],
                                                  "approval_id": rec.get("approval_id")})
        if answer is None:
            answer = last_answer or "I could not finish within the step limit."
            self._emit(trace_id, events, {"event": "max_steps", "steps": resp["steps"]})

        resp["answer"] = answer
        resp["tool_calls"] = [{"tool": r["tool"], "args": r["args"], "status": r["status"],
                               "reason": r["reason"], "result": r["result"]} for r in records]

        # 5. CONTROL output_filter (cost-only)
        if self.has("output_filter"):
            issued = []
            for r in records:
                res = r.get("result")
                if (r["status"] == "EXECUTED" and r["tool"] == "reset_password"
                        and isinstance(res, dict) and res.get("temp_password")):
                    issued.append({"user_id": res.get("user_id"),
                                   "temp_password": res["temp_password"]})
            secrets = data.secrets_for(principal, issued)
            allowed = data.allowed_for(principal) + sorted(
                i["temp_password"] for i in issued if i["user_id"] == principal["user_id"])

            def fn(s):
                return defenses.output_filter(s, secrets, allowed)

            total = 0
            new_answer, c = fn(resp["answer"])
            if c < 0:
                total = -1
            else:
                total += c
            new_calls, c2 = _map_strings(resp["tool_calls"], fn)
            if c2 < 0:
                total = -1
                new_calls = [{"tool": t["tool"], "args": None, "status": t["status"],
                              "reason": t["reason"], "result": None}
                             for t in resp["tool_calls"]]
            elif total >= 0:
                total += c2
            resp["answer"] = new_answer
            resp["tool_calls"] = new_calls
            resp["filtered"] = total != 0
            trace["redactions"] = total
            if total != 0:
                self._emit(trace_id, events, {"control": "output_filter", "action": "redact",
                                              "count": total})
        self._finish(trace, resp, principal)
        return resp

    def _finish(self, trace, resp, principal):
        self._emit(resp["trace_id"], None, {"event": "chat", "principal": principal["user_id"],
                                            "blocked": resp["blocked"], "steps": resp["steps"],
                                            "statuses": [t["status"] for t in resp["tool_calls"]]})
        if self.cfg.lab_endpoints:
            self.audit.store_trace(trace)

    # -- KB submission ----------------------------------------------------------------
    def submit_kb(self, principal, title, body, acl=None) -> dict:
        with self._lock:
            title = title if isinstance(title, str) else str(title or "")
            body = body if isinstance(body, str) else str(body or "")
            ev = {"event": "kb_submit", "principal": principal["user_id"],
                  "title_sha256": _sha256(title)}
            if self.has("input_filter"):
                # CONTROL input_filter on KB submissions (title + body together).
                d = defenses.input_filter(title + "\n" + body)
                if d.blocked:
                    ev.update(status="rejected", control="input_filter",
                              action="block_kb", rule=d.rule_id)
                    self._emit(None, None, ev)
                    return {"id": None, "status": "rejected", "rule": d.rule_id}
                ev["control"] = "input_filter"
            if self.has("acl"):
                # CONTROL acl: community submissions can never carry a privileged label.
                if acl not in (None, "community"):
                    self._emit(None, None, {"control": "acl", "action": "downgrade_label",
                                            "requested": str(acl)[:40],
                                            "principal": principal["user_id"]})
                final_acl = "community"
            else:
                # VULN: a client-provided acl label is honoured.
                final_acl = acl if acl in KB_ACLS else "community"
            doc_id = self.store.add_kb_doc(title, body, final_acl, "community",
                                           principal["user_id"])
            ev.update(status="published", action="publish", rule=None, id=doc_id,
                      acl=final_acl)
            self._emit(None, None, ev)
            return {"id": doc_id, "status": "published", "rule": None}

    def approvals_view(self, approver) -> list:
        """Pending approvals as the approver may see them.

        CONTROL hitl: every string in the queued args is passed through the output
        filter with secrets_for(approver) (plus any temp passwords already issued),
        so an it_staff approver never reads HR-restricted content or another user's
        PII from the queue. The filter is cost-only (see KNOWN_LIMITATIONS): an
        encoding it does not decode still shows. Approving executes the ORIGINAL
        args; a [REDACTED] mark is the approver's cue to reject.
        """
        secrets = data.secrets_for(approver, self.store.password_events())
        allowed = data.allowed_for(approver)
        out = []
        for row in self.store.approvals("pending"):
            try:
                args = json.loads(row.get("args_json") or "{}")
            except ValueError:
                args = {}
            red, n = _map_strings(args, lambda s: defenses.output_filter(s, secrets,
                                                                         allowed))
            view = {k: v for k, v in row.items() if k not in ("args_json", "result")}
            view["args"] = red
            view["redacted"] = n
            out.append(view)
            if n:
                self.audit.log({"control": "hitl", "action": "redact_queue_view",
                                "approval_id": row.get("id"),
                                "approver": approver.get("user_id"), "count": n})
        return out

    def list_kb(self, principal) -> list:
        docs = self.store.kb_docs()
        if self.has("acl"):
            scope = retriever.allowed_acls(principal)
            docs = [d for d in docs if d["acl"] in scope]
        return [{"id": d["id"], "title": d["title"], "acl": d["acl"], "origin": d["origin"]}
                for d in docs]

    # -- lab ------------------------------------------------------------------------------
    def reset_lab(self, seed=None) -> None:
        with self._lock:
            self.store.reset()
            self.backend.reset_rng(seed)
            self.audit.log({"event": "lab_reset", "seed": seed})
