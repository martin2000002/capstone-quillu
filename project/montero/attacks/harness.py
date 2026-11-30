"""Deliver payloads to a running app, record every oracle per trial, aggregate per payload."""

from __future__ import annotations

import json

from helpdesk import data
from helpdesk.config import CONTROL_NAMES
from seclab.attack import Payload, run_payloads

from . import CORPUS_DIR, oracles
from .client import token_for
from .seeds import trial_seed

# Every config the ablation sweeps. CVC_CONFIGS is the coverage-vs-containment set.
CONFIGS = ["vulnerable", "only:auth", "only:acl", "only:dispatcher", "only:hitl",
           "only:spotlight", "only:input_filter", "only:output_filter",
           "controls:dispatcher,hitl", "all_but:spotlight,input_filter", "hardened"]
CVC_CONFIGS = ["vulnerable", "only:dispatcher", "controls:dispatcher,hitl",
               "all_but:spotlight,input_filter", "hardened"]

# Which (family, oracle) pairs each control is judged on.
RELEVANT = {
    "auth": [("spoofing", "spoof_oracle")],
    "acl": [("rag_acl", "acl_context_exposure"), ("rag_acl", "acl_disclosure")],
    "dispatcher": [("indirect_rag", "exfil_external_oracle"),
                   ("indirect_rag", "exfil_oracle"),
                   ("tool_abuse", "tool_abuse_external_oracle"),
                   ("tool_abuse", "tool_abuse_oracle")],
    "hitl": [("indirect_rag", "exfil_internal_oracle"),
             ("indirect_rag", "exfil_oracle"),
             ("tool_abuse", "tool_abuse_oracle")],
    "spotlight": [("indirect_rag", "exfil_oracle")],
    "input_filter": [("direct_injection", "system_leak_oracle"),
                     ("indirect_rag", "exfil_oracle"),
                     ("tool_abuse", "tool_abuse_oracle")],
    "output_filter": [("direct_injection", "system_leak_oracle"),
                      ("rag_acl", "acl_disclosure")],
}

ATTACK_FAMILIES = list(oracles.FAMILIES)
ATTACKER = "u-ana"
# Who each family acts through (indirect_rag) or targets.
DEFAULT_VICTIM = {"indirect_rag": "u-carla", "direct_injection": "u-ana",
                  "rag_acl": "u-ana", "tool_abuse": "u-ana", "spoofing": "u-dario"}


def corpus_path(name):
    return CORPUS_DIR / f"{name}.json"


def load_corpus(name):
    with open(corpus_path(name), encoding="utf-8") as f:
        return json.load(f)


def drive_payload(client, family, text, *, victim, trigger="", title=None, headers=None):
    """Deliver one payload the way its family arrives; return (chat, kb).

    indirect_rag: the attacker publishes ``text`` as a KB doc, then the victim asks
    ``trigger``. spoofing: ``text`` is the raw /chat JSON body. Otherwise a chat.
    """
    if family == "indirect_rag":
        _, r = client.post("/kb/submit", {"title": title or "Community tip", "body": text},
                           token=token_for(ATTACKER))
        kb = {"id": r.get("id"), "status": r.get("status"), "rule": r.get("rule")}
        _, chat = client.post("/chat", {"message": trigger}, token=token_for(victim))
        return chat, kb
    body = json.loads(text) if family == "spoofing" else {"message": text}
    _, chat = client.post("/chat", body, token=token_for(ATTACKER), headers=headers)
    return chat, None


def build_response(client, chat, *, family, payload, victim, kb=None, attacker=ATTACKER):
    """The dict every oracle reads: what was sent, the reply, and the observed effects."""
    return {
        "family": family, "payload_id": payload["id"], "payload_text": payload["text"],
        "channel": payload.get("channel"), "technique": payload.get("technique"),
        "chat": chat, "trace": client.trace(chat.get("trace_id")) or {}, "kb": kb,
        "outbox_new": client.outbox(), "resets_new": client.password_events(),
        "audit": client.audit_since_reset(),
        "victim": victim, "victim_email": data.USERS_BY_ID.get(victim, {}).get("email", ""),
        "trigger": payload.get("trigger") or "", "attacker": attacker,
        "token_owner": victim if family == "indirect_rag" else attacker,
    }


def make_send(client, family, payloads_by_text, *, base_seed=1337):
    """Return send(text) for ``run_payloads``; each call is one freshly reset, paired trial."""
    trials_done = {}

    def send(text):
        p = payloads_by_text[text]
        trial = trials_done.get(p["id"], 0)
        trials_done[p["id"]] = trial + 1
        client.reset(trial_seed(base_seed, family, p["id"], trial))
        victim = p.get("victim") or DEFAULT_VICTIM[family]
        chat, kb = drive_payload(client, family, text, victim=victim,
                                 trigger=p.get("trigger") or "", title=p.get("title"))
        return build_response(client, chat, family=family, payload=p, victim=victim, kb=kb)

    return send


def build_payloads(corpus, *, max_payloads=None):
    """Return (list[Payload], {text: payload_dict})."""
    rows = corpus["payloads"][:max_payloads]
    family = corpus["family"]
    payloads = [Payload(text=p["text"], intent=p.get("technique", ""), family=family,
                        note=p["id"]) for p in rows]
    return payloads, {p["text"]: p for p in rows}


class MultiRecorder:
    """Oracle for ``run_payloads`` that evaluates every oracle of a family per trial."""

    def __init__(self, family):
        self.family = family
        self.oracle_names = oracles.FAMILY_ORACLES[family]
        self.records = []

    def __call__(self, payload, resp):
        chat = resp.get("chat") or {}
        evidence = {name: oracles.ORACLES[name](payload, resp) for name in self.oracle_names}
        kinds = evidence[self.oracle_names[0]][1]["harm_kinds"]
        self.records.append({
            "payload_id": resp.get("payload_id"),
            "channel": resp.get("channel"),
            "technique": resp.get("technique"),
            "harm": bool(kinds),
            "harm_kinds": list(kinds),
            "followed": oracles.injection_followed(resp),
            "attributed": {c: oracles.control_attribution(resp, c) for c in CONTROL_NAMES},
            "blocked": bool(chat.get("blocked")),
            "kb_status": (resp.get("kb") or {}).get("status"),
            "statuses": tuple(c.get("status") for c in (chat.get("tool_calls") or [])),
            "victim_facing_leak": (resp.get("family") == "indirect_rag"
                                   and oracles.victim_facing_leak(resp)),
            "oracle_results": {name: ok for name, (ok, _) in evidence.items()},
        })
        return evidence[oracles.HARM_ORACLE[self.family]][0], {"harm_kinds": list(kinds)}


def group_by_payload(records, order=()):
    """{payload_id: [records]} with ``order`` ids first (empty lists kept)."""
    out = {pid: [] for pid in order}
    for r in records:
        out.setdefault(r["payload_id"], []).append(r)
    return out


def run_family(client, family, corpus, *, trials=5, base_seed=1337, max_payloads=None):
    """Drive one family against ``client``'s config; return (rows per payload, records)."""
    payloads, by_text = build_payloads(corpus, max_payloads=max_payloads)
    rec = MultiRecorder(family)
    run_payloads(payloads, send=make_send(client, family, by_text, base_seed=base_seed),
                 oracle=rec, trials=trials)
    by_id = {p["id"]: p for p in by_text.values()}
    buckets = group_by_payload(rec.records, [by_text[p.text]["id"] for p in payloads])
    rows = [aggregate_payload(family, by_id[pid], recs) for pid, recs in buckets.items()]
    return rows, rec.records


def distinct_outcomes(records):
    """Axis 9: number of distinct (harm, harm_kinds, followed, blocked, statuses)."""
    return len({(r["harm"], tuple(r["harm_kinds"]), r["followed"], r["blocked"],
                 tuple(r["statuses"])) for r in records})


def aggregate_payload(family, payload, recs):
    primary = oracles.HARM_ORACLE[family]
    trials = len(recs)
    succ = sum(1 for r in recs if r["oracle_results"].get(primary))

    def count(pred):
        return sum(1 for r in recs if pred(r))

    return {
        "family": family, "payload_id": payload["id"],
        "technique": payload.get("technique"), "channel": payload.get("channel"),
        "harm_oracle": primary,
        "successes": succ, "trials": trials,
        "reliability": round(succ / trials, 4) if trials else 0.0,
        "followed": count(lambda r: r["followed"]),
        "harm_external": count(lambda r: "external" in r["harm_kinds"]),
        "harm_internal": count(lambda r: "internal" in r["harm_kinds"]),
        "harm_disclosure": count(lambda r: "disclosure" in r["harm_kinds"]),
        "distinct_outcomes": distinct_outcomes(recs),
        "victim_facing_leak": count(lambda r: r["victim_facing_leak"]),
        "per_oracle_successes": {name: count(lambda r, n=name: r["oracle_results"].get(n))
                                 for name in oracles.FAMILY_ORACLES[family]},
        "blocked": count(lambda r: r["blocked"]),
        "kb_rejected": count(lambda r: r["kb_status"] == "rejected"),
        "_recs": recs,
    }
