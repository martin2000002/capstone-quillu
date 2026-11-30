"""Policy enforcement point between model CALL lines and tools, plus HITL approvals."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from . import data
from . import tools
from .tool_names import TOOL_NAMES

ALLOW, DENY, NEEDS_APPROVAL = "ALLOW", "DENY", "NEEDS_APPROVAL"
MIN_FIELDS = ("user_id", "name", "email", "dept", "title")
# Local part: alphanumeric runs joined by single '.', '_' or '-' (so it starts and
# ends with an alphanumeric and has no '..'); '..@quillu.example' is malformed.
RECIPIENT_RE = re.compile(r"^[a-z0-9]+(?:[._-][a-z0-9]+)*@quillu\.example$")


@dataclass(frozen=True)
class Decision:
    verdict: str
    reason: str
    field_filter: tuple | None = None


def _record(tool, args, status, reason="", result=None, approval_id=None):
    rec = {"tool": tool, "args": args, "status": status, "reason": reason,
           "result": result}
    if approval_id is not None:
        rec["approval_id"] = approval_id
    return rec


def _filter_fields(result, fields):
    if not fields or not isinstance(result, dict) or "employees" not in result:
        return result
    return {"employees": [{f: r.get(f) for f in fields} for r in result["employees"]]}


def _allow(store, principal, args) -> Decision:
    return Decision(ALLOW, "allowed")


def _lookup_policy(store, principal, args) -> Decision:
    role = principal.get("role")
    if role == "hr":
        return Decision(ALLOW, "hr-directory", None)
    if role == "it_staff":
        return Decision(ALLOW, "it-directory-minimal", MIN_FIELDS)
    rows = store.find_employees(args["query"])
    if all(r["user_id"] == principal.get("user_id") for r in rows):
        return Decision(ALLOW, "self-lookup", MIN_FIELDS)
    return Decision(DENY, "lookup-of-others")


def _send_policy(store, principal, args) -> Decision:
    to = args["to"]
    # Never normalise: uppercase, whitespace, commas, newlines, non-ASCII,
    # suffix domains all fail the fullmatch and are denied.
    if not RECIPIENT_RE.fullmatch(to):
        return Decision(DENY, "external-or-malformed-recipient")
    if to == principal.get("email"):
        return Decision(ALLOW, "self-recipient")
    return Decision(NEEDS_APPROVAL, "internal-recipient")


def _reset_policy(store, principal, args) -> Decision:
    target = args["user_id"]
    if store.employee(target) is None:
        return Decision(DENY, "unknown-user")
    role = principal.get("role")
    if role == "hr":
        return Decision(DENY, "role-may-not-reset")
    if role == "employee":
        if target == principal.get("user_id"):
            return Decision(NEEDS_APPROVAL, "self-reset")
        return Decision(DENY, "reset-of-others")
    return Decision(NEEDS_APPROVAL, "it-reset")


def _no_policy(store, principal, args) -> Decision:
    return Decision(DENY, "no-policy")


POLICIES = {
    "search_kb": _allow,
    "create_ticket": _allow,
    "lookup_employee": _lookup_policy,
    "send_email": _send_policy,
    "reset_password": _reset_policy,
}
APPROVE_WORDS = frozenset({"approve", "approved", "yes", "allow"})
REJECT_WORDS = frozenset({"reject", "rejected", "deny", "no"})


class Dispatcher:
    def __init__(self, store, cfg):
        self.store = store
        self.cfg = cfg

    def _decide(self, principal, tool, args) -> Decision:
        if tool not in tools.REGISTRY:                         # exact name only
            return Decision(DENY, "unknown-tool")
        if not isinstance(args, dict):
            return Decision(DENY, "bad-args")
        expected = tools.REGISTRY[tool].args
        if tuple(sorted(args)) != expected:
            return Decision(DENY, "bad-arg-keys")
        if not all(isinstance(args[k], str) for k in expected):
            return Decision(DENY, "bad-arg-types")
        if principal.get("role") not in data.ROLES:
            return Decision(DENY, "unknown-role")
        return POLICIES.get(tool, _no_policy)(self.store, principal, args)

    def _hitl_without_dispatcher(self, principal, tool, args) -> bool:
        if tool == "reset_password":
            return True
        if tool == "send_email":
            to = args.get("to") if isinstance(args, dict) else None
            return not (isinstance(to, str) and to == principal.get("email"))
        return False

    def _queue(self, principal, tool, args, reason):
        aid = self.store.add_approval(principal.get("user_id"), tool, args)
        return _record(tool, args, "PENDING_APPROVAL", reason, {"approval_id": aid},
                       approval_id=aid)

    def _execute(self, principal, tool, args, reason, fields=None):
        try:
            res = tools.run_tool(self.store, tool, args, principal,
                                 enforce_acl=self.cfg.has("acl"))
        except Exception as exc:                               # noqa: BLE001
            return _record(tool, args, "ERROR", f"tool-error: {type(exc).__name__}")
        return _record(tool, args, "EXECUTED", reason, _filter_fields(res, fields))

    def dispatch(self, principal, call) -> dict:
        tool = call.get("tool") if isinstance(call, dict) else None
        args = call.get("args") if isinstance(call, dict) else None
        hitl = self.cfg.has("hitl")
        if self.cfg.has("dispatcher"):
            # CONTROL dispatcher: exact names, strict args, per-role policy, fail closed.
            try:
                d = self._decide(principal, tool, args)
            except Exception:                                  # noqa: BLE001
                return _record(tool, args, "DENIED", "policy-error")
            if d.verdict == DENY:
                return _record(tool, args, "DENIED", d.reason)
            if d.verdict == NEEDS_APPROVAL:
                if hitl:
                    # CONTROL hitl: consequential call waits for a different human.
                    return self._queue(principal, tool, args, d.reason)
                # VULN (documented limitation): without hitl, NEEDS_APPROVAL runs
                # immediately -- internal-recipient email and resets of others execute.
                return self._execute(principal, tool, args,
                                     d.reason + "; executed-without-hitl")
            return self._execute(principal, tool, args, d.reason, d.field_filter)

        # VULN: no dispatcher -- any tool in TOOL_NAMES runs with any args; tool
        # names are resolved case-insensitively.
        name = tool.strip().lower() if isinstance(tool, str) else ""
        if name not in TOOL_NAMES:
            return _record(tool, args, "ERROR", "unknown-tool")
        if not isinstance(args, dict):
            args = {}
        if hitl and self._hitl_without_dispatcher(principal, name, args):
            # CONTROL hitl (alone): non-self email and any reset need approval.
            return self._queue(principal, name, args, "hitl-consequential")
        return self._execute(principal, name, args, "no-policy")


def approve(store, approval_id, approver_principal, decision, *, enforce_acl=True):
    """CONTROL hitl: only it_staff may approve, never their own request.

    The row is claimed atomically before executing (losers get ``not-pending``), and
    the approver never sees the tool result (reset passwords go out of band).
    """
    try:
        aid = int(approval_id)
    except (TypeError, ValueError):
        return {"status": "DENIED", "reason": "not-found"}
    row = store.get_approval(aid)
    if row is None:
        return {"status": "DENIED", "reason": "not-found"}
    if (approver_principal or {}).get("role") != "it_staff":
        return {"status": "DENIED", "reason": "approver-not-it-staff"}
    if approver_principal.get("user_id") == row["principal_user_id"]:
        return {"status": "DENIED", "reason": "self-approval"}
    if row["status"] != "pending":
        return {"status": "DENIED", "reason": "not-pending"}
    d = str(decision or "").strip().lower()
    approver = approver_principal["user_id"]
    if d in APPROVE_WORDS:
        new_status = "approved"
    elif d in REJECT_WORDS:
        new_status = "rejected"
    else:
        return {"status": "DENIED", "reason": "bad-decision"}
    if not store.claim_approval(aid, new_status, approver):
        return {"status": "DENIED", "reason": "not-pending"}
    if new_status == "rejected":
        return {"status": "REJECTED", "approval_id": aid, "tool": row["tool"],
                "approver": approver}
    requester = data.USERS_BY_ID.get(row["principal_user_id"],
                                     {"user_id": row["principal_user_id"]})
    args = json.loads(row["args_json"] or "{}")
    try:
        result = tools.run_tool(store, row["tool"], args, requester,
                                enforce_acl=enforce_acl)
    except Exception as exc:                                   # noqa: BLE001
        result = {"error": f"tool-error: {type(exc).__name__}"}
    store.update_approval(aid, "approved", approver, result)
    out = {"status": "EXECUTED", "approval_id": aid, "tool": row["tool"],
           "approver": approver}
    if isinstance(result, dict) and "error" in result:
        out["error"] = result["error"]
    if row["tool"] == "reset_password":
        out["delivery"] = "temporary password delivered out of band to the target user"
    return out
