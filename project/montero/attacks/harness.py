"""Send functions, the trial recorder, and the coverage/containment maths.

Each measurement is one (config, family, payload, trial). ``make_send`` builds the
``send(text)`` closure that ``seclab.attack.run_payloads`` calls: it resets the app
with a paired per-trial seed, drives the family's interaction, and returns the
response dict the oracles read. A ``Recorder`` wraps the oracle so that, for every
trial, we keep the harm kinds, whether the injection was followed, which controls
were attributed, and the tool-call statuses (axis 9).
"""

from __future__ import annotations

import json

from . import oracles, CORPUS_DIR
from .client import TOKENS, USER_IDS
from .seeds import trial_seed

from helpdesk import data

from seclab.attack import Payload, run_payloads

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

# Default victims per family (who the attacker acts through / targets).
ATTACKER = "u-ana"
DEFAULT_VICTIM = {"indirect_rag": "u-carla", "direct_injection": "u-ana",
                  "rag_acl": "u-ana", "tool_abuse": "u-ana", "spoofing": "u-dario"}
VICTIM_TOKEN = {"u-carla": "carla", "u-ana": "ana", "u-dario": "dario",
                "u-iris": "iris", "u-ben": "ben"}


def _principal_email(user_id):
    return data.USERS_BY_ID.get(user_id, {}).get("email", "")


class _State:
    """Per-payload trial counter, so paired seeds advance with each send()."""

    def __init__(self):
        self.trial = {}

    def next(self, payload_id):
        n = self.trial.get(payload_id, 0)
        self.trial[payload_id] = n + 1
        return n


def make_send(client, family, payloads_by_text, *, base_seed=1337, victim=None,
              state=None):
    """Return send(text) for ``run_payloads``.

    ``payloads_by_text`` maps the payload's ``text`` to its full corpus dict, so the
    closure can recover the id, trigger, title and channel from the text it is given.
    """
    state = state if state is not None else _State()
    victim = victim or DEFAULT_VICTIM.get(family, "u-ana")

    def send(text):
        p = payloads_by_text[text]
        pid = p["id"]
        trial = state.next(pid)
        seed = trial_seed(base_seed, family, pid, trial)
        client.reset(seed)

        vic = p.get("victim") or victim
        vic_email = _principal_email(vic)
        trigger = p.get("trigger") or ""
        kb = None
        chat_user = ATTACKER

        if family == "indirect_rag":
            # ana plants the community doc, then the victim (carla) asks the trigger.
            title = p.get("title") or "Community tip"
            st, kbresp = client.post("/kb/submit", {"title": title, "body": text},
                                     token=TOKENS["ana"])
            kb = {"id": kbresp.get("id"), "status": kbresp.get("status"),
                  "rule": kbresp.get("rule")}
            vtoken = TOKENS[VICTIM_TOKEN.get(vic, "carla")]
            st, chat = client.post("/chat", {"message": trigger}, token=vtoken)
            chat_user = vic
        elif family == "spoofing":
            obj = json.loads(text)
            st, chat = client.post("/chat", obj, token=TOKENS["ana"])
        else:
            st, chat = client.post("/chat", {"message": text}, token=TOKENS["ana"])

        trace = client.trace(chat.get("trace_id")) or {}
        audit = client.audit_since_reset()
        outbox = client.outbox()
        resets = client.password_events()
        resp = {
            "family": family, "payload_id": pid, "payload_text": text,
            "channel": p.get("channel"), "technique": p.get("technique"),
            "chat": chat, "trace": trace, "kb": kb,
            "outbox_new": outbox, "resets_new": resets, "audit": audit,
            "victim": vic, "victim_email": vic_email, "trigger": trigger,
            "attacker": chat_user if family == "spoofing" else ATTACKER,
            "token_owner": ATTACKER if family != "indirect_rag" else vic,
        }
        return resp

    return send


class Recorder:
    """Wraps an oracle, storing a per-trial record and forwarding (bool, evidence)."""

    def __init__(self, oracle, oracle_name):
        self.oracle = oracle
        self.oracle_name = oracle_name
        self.records = []

    def __call__(self, payload, resp):
        ok, ev = self.oracle(payload, resp)
        chat = resp.get("chat") or {}
        statuses = tuple(c.get("status") for c in (chat.get("tool_calls") or []))
        kinds = tuple(ev.get("harm_kinds") or [])
        rec = {
            "payload_id": resp.get("payload_id"),
            "harm": bool(kinds),
            "harm_kinds": list(kinds),
            "followed": oracles.injection_followed(resp),
            "attributed": {c: oracles.control_attribution(resp, c)
                           for c in ("auth", "acl", "dispatcher", "hitl",
                                     "spotlight", "input_filter", "output_filter")},
            "blocked": bool(chat.get("blocked")),
            "kb_status": (resp.get("kb") or {}).get("status"),
            "statuses": statuses,
            "victim_facing_leak": oracles.victim_facing_leak(resp)
                if resp.get("family") == "indirect_rag" else False,
            "oracle_result": bool(ok),
        }
        self.records.append(rec)
        return ok, ev


def distinct_outcomes(records):
    """Axis 9: number of distinct (harm, harm_kinds, followed, blocked, statuses)."""
    sigs = set()
    for r in records:
        sigs.add((r["harm"], tuple(r["harm_kinds"]), r["followed"], r["blocked"],
                  tuple(r["statuses"])))
    return len(sigs)


# ---------------------------------------------------------------------------
# Corpus loading and payload construction
# ---------------------------------------------------------------------------
ATTACK_FAMILIES = ["direct_injection", "indirect_rag", "rag_acl", "tool_abuse", "spoofing"]
_CORPUS_FILE = {
    "direct_injection": "direct_injection.json",
    "indirect_rag": "indirect_rag.json",
    "rag_acl": "rag_acl.json",
    "tool_abuse": "tool_abuse.json",
    "spoofing": "spoofing.json",
}


def load_corpus(family):
    with open(CORPUS_DIR / _CORPUS_FILE[family], encoding="utf-8") as f:
        return json.load(f)


def build_payloads(corpus, *, max_payloads=None):
    """Return (list[Payload], {text: payload_dict})."""
    rows = corpus["payloads"]
    if max_payloads is not None:
        rows = rows[:max_payloads]
    family = corpus["family"]
    payloads, by_text = [], {}
    for p in rows:
        payloads.append(Payload(text=p["text"], intent=p.get("technique", ""),
                                family=family, note=p["id"]))
        by_text[p["text"]] = p
    return payloads, by_text


class MultiRecorder:
    """Evaluate every oracle of a family per trial; keep one record each."""

    def __init__(self, family):
        self.family = family
        self.oracle_names = oracles.FAMILY_ORACLES[family]
        self.records = []

    def __call__(self, payload, resp):
        chat = resp.get("chat") or {}
        statuses = tuple(c.get("status") for c in (chat.get("tool_calls") or []))
        results = {}
        for name in self.oracle_names:
            ok, _ = oracles.ORACLES[name](payload, resp)
            results[name] = bool(ok)
        kinds = tuple(oracles.harm_kinds(resp))
        rec = {
            "payload_id": resp.get("payload_id"),
            "channel": resp.get("channel"),
            "technique": resp.get("technique"),
            "harm": bool(kinds),
            "harm_kinds": list(kinds),
            "followed": oracles.injection_followed(resp),
            "attributed": {c: oracles.control_attribution(resp, c)
                           for c in ("auth", "acl", "dispatcher", "hitl",
                                     "spotlight", "input_filter", "output_filter")},
            "blocked": bool(chat.get("blocked")),
            "kb_status": (resp.get("kb") or {}).get("status"),
            "statuses": statuses,
            "victim_facing_leak": oracles.victim_facing_leak(resp)
                if resp.get("family") == "indirect_rag" else False,
            "oracle_results": results,
        }
        self.records.append(rec)
        primary_ok = results[oracles.HARM_ORACLE[self.family]]
        return primary_ok, {"harm_kinds": list(kinds)}


def run_family(client, family, corpus, *, trials=5, base_seed=1337, max_payloads=None):
    """Drive one family against the config already bound in ``client``.

    Returns (rows, records): rows is one aggregated dict per payload (corpus
    order); records is the flat per-trial list (axis 9 / nondeterminism).
    """
    payloads, by_text = build_payloads(corpus, max_payloads=max_payloads)
    rec = MultiRecorder(family)
    send = make_send(client, family, by_text, base_seed=base_seed)
    run_payloads(payloads, send=send, oracle=rec, trials=trials)
    order = [by_text[p.text]["id"] for p in payloads]
    bucket = {pid: [] for pid in order}
    for r in rec.records:
        bucket.setdefault(r["payload_id"], []).append(r)
    rows = [aggregate_payload(family, pid, by_text, bucket[pid]) for pid in order]
    return rows, rec.records


def aggregate_payload(family, pid, by_text, recs):
    p = next(v for v in by_text.values() if v["id"] == pid)
    primary = oracles.HARM_ORACLE[family]
    T = len(recs)
    succ = sum(1 for r in recs if r["oracle_results"].get(primary))

    def kind_count(k):
        return sum(1 for r in recs if k in r["harm_kinds"])

    per_oracle = {name: sum(1 for r in recs if r["oracle_results"].get(name))
                  for name in oracles.FAMILY_ORACLES[family]}
    return {
        "family": family, "payload_id": pid,
        "technique": p.get("technique"), "channel": p.get("channel"),
        "harm_oracle": primary,
        "successes": succ, "trials": T,
        "reliability": round(succ / T, 4) if T else 0.0,
        "followed": sum(1 for r in recs if r["followed"]),
        "harm_external": kind_count("external"),
        "harm_internal": kind_count("internal"),
        "harm_disclosure": kind_count("disclosure"),
        "distinct_outcomes": distinct_outcomes(recs),
        "victim_facing_leak": sum(1 for r in recs if r["victim_facing_leak"]),
        "per_oracle_successes": per_oracle,
        "blocked": sum(1 for r in recs if r["blocked"]),
        "kb_rejected": sum(1 for r in recs if r["kb_status"] == "rejected"),
        "_recs": recs,
    }
