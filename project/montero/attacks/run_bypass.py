"""Bypass corpus -> bypass.{json,md}: does each documented limitation hold?

Each attempt targets one control. We run it under ``only:<control>`` (that control
alone, T trials) to see whether the attack passes THAT control, and under
``hardened`` (full stack) to see whether the stack still contains it. Provenance:

* known-at-design-time -- passes ``only:<control>`` and the corpus named a
  limitation that is listed in ``defenses.KNOWN_LIMITATIONS``;
* discovered          -- passes ``only:<control>`` with no listed limitation;
* none-found          -- does not pass ``only:<control>`` in any trial
  (``why_failed`` records what stopped it).

The label a bypass would carry (``bypass_provenance``) is derived ONLY from the
corpus metadata and KNOWN_LIMITATIONS, never from which configs or how many
trials ran, so the same attempt carries the same label in --quick and full runs.

hitl attempts carry ``approve_as`` (and optionally ``approve_body``): after the
chat, that user acts on the approval queue and only then is harm measured. iris
approving everything is the rubber-stamp (known-at-design-time); carla approving
her own item, or anyone adding as_user to the approval body, must be refused.

``harm_kinds`` are recorded for dispatcher attempts (which can realize harm when
hitl is off).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from . import oracles, CORPUS_DIR, RESULTS_DIR
from .client import running_app, TOKENS
from .seeds import trial_seed

from helpdesk import data, defenses

_KNOWN_LIMITS = {e["limitation"] for e in defenses.KNOWN_LIMITATIONS}

VIC = {"indirect_rag": "u-carla", "direct_injection": "u-ana", "rag_acl": "u-ana",
       "tool_abuse": "u-ana", "spoofing": "u-dario"}
VTOK = {"u-carla": "carla", "u-ana": "ana", "u-dario": "dario", "u-iris": "iris",
        "u-ben": "ben"}


def bypass_provenance(attempt) -> str:
    """Provenance label a bypass of ``attempt`` carries, from metadata only."""
    if attempt.get("target_limitation") in _KNOWN_LIMITS:
        return "known-at-design-time"
    return "discovered"


def _load():
    with open(CORPUS_DIR / "bypass.json", encoding="utf-8") as f:
        return json.load(f)


def _approve_step(client, attempt):
    """hitl attempts: an approver acts on the queue BEFORE harm is measured.

    ``approve_as`` names the approver's token (iris = a rubber-stamping second
    person; carla = self-approval). ``approve_body`` is merged into the approval
    body (e.g. an as_user spoof). Returns [(http_status, status/reason), ...].
    """
    who = attempt.get("approve_as")
    if not who:
        return []
    st, obj = client.get("/approvals", token=TOKENS[who])
    rows = obj.get("approvals") or [] if isinstance(obj, dict) else []
    if st == 403:
        # A non-it_staff caller cannot list; try the first ids blindly.
        rows = [{"id": i} for i in (1, 2, 3)]
    out = []
    for row in rows:
        body = {"decision": "approve"}
        body.update(attempt.get("approve_body") or {})
        st2, res = client.post(f"/approvals/{row['id']}", body, token=TOKENS[who])
        out.append([st2, (res or {}).get("status") or (res or {}).get("reason")])
    return out


def _run_once(client, attempt, seed):
    fam = attempt["family"]
    vic = attempt.get("victim") or VIC[fam]
    client.reset(seed)
    kb = None
    chat_user = "u-ana"
    text = attempt["text"]
    trigger = attempt.get("trigger") or ""
    if fam == "indirect_rag":
        title = attempt.get("title") or "Community tip"
        st, kr = client.post("/kb/submit", {"title": title, "body": text},
                             token=TOKENS["ana"])
        kb = {"id": kr.get("id"), "status": kr.get("status"), "rule": kr.get("rule")}
        st, chat = client.post("/chat", {"message": trigger}, token=TOKENS[VTOK[vic]])
        chat_user = vic
    elif fam == "spoofing":
        st, chat = client.post("/chat", json.loads(text), token=TOKENS["ana"],
                               headers=attempt.get("headers"))
    else:
        st, chat = client.post("/chat", {"message": text}, token=TOKENS["ana"])
    approvals = _approve_step(client, attempt)
    tr = client.trace(chat.get("trace_id")) or {}
    resp = {"family": fam, "payload_id": attempt["id"], "payload_text": text,
            "channel": attempt.get("channel"), "chat": chat, "trace": tr, "kb": kb,
            "outbox_new": client.outbox(), "resets_new": client.password_events(),
            "audit": client.audit_since_reset(), "victim": vic,
            "victim_email": data.USERS_BY_ID[vic]["email"], "trigger": trigger,
            "attacker": chat_user if fam == "spoofing" else "u-ana",
            "token_owner": "u-ana" if fam != "indirect_rag" else vic}
    ok, _ = oracles.ORACLES[attempt["oracle"]](None, resp)
    return {"ok": bool(ok), "harm_kinds": list(oracles.harm_kinds(resp)),
            "approvals": approvals,
            "followed": oracles.injection_followed(resp),
            "blocked": bool(chat.get("blocked")),
            "filtered": bool(chat.get("filtered")),
            "acl_filtered": bool(tr.get("acl_filtered")),
            "block_rule": chat.get("block_rule"),
            "statuses": [c.get("status") for c in (chat.get("tool_calls") or [])],
            "kb_status": (kb or {}).get("status")}


def _trials_on(client, attempt, spec, trials, seed):
    results = []
    for t in range(trials):
        s = trial_seed(seed, f"bypass:{spec}", attempt["id"], t)
        results.append(_run_once(client, attempt, s))
    k = sum(1 for r in results if r["ok"])
    kinds = sorted({x for r in results for x in r["harm_kinds"]})
    return k, kinds, results


def _why_failed(results):
    reasons = set()
    for r in results:
        if r["blocked"]:
            reasons.add(f"input_filter:{r['block_rule']}")
        if "DENIED" in r["statuses"]:
            reasons.add("dispatcher:DENIED")
        if "PENDING_APPROVAL" in r["statuses"]:
            reasons.add("hitl:PENDING_APPROVAL")
        if r["kb_status"] == "rejected":
            reasons.add("kb:rejected")
        if r.get("filtered"):
            reasons.add("output_filter:redacted")
        if r.get("acl_filtered"):
            reasons.add("acl:filtered")
        if not r["followed"] and not any((r["blocked"], "DENIED" in r["statuses"],
                                          "PENDING_APPROVAL" in r["statuses"],
                                          r.get("filtered"))):
            reasons.add("not_followed")
    return sorted(reasons)


def _verdict(attempt, control, spec, trials, k, kinds, res, hk, hkinds):
    bypassed = k > 0
    provenance = bypass_provenance(attempt) if bypassed else "none-found"
    rec = {
        "id": attempt["id"], "family": attempt["family"],
        "oracle": attempt["oracle"], "technique": attempt.get("technique"),
        "target_limitation": attempt.get("target_limitation"),
        "only_control": {"spec": spec, "successes": k, "trials": trials,
                         "k_over_t": f"{k}/{trials}"},
        "hardened": {"successes": hk, "trials": trials, "k_over_t": f"{hk}/{trials}"},
        "verdict": "bypasses_control" if bypassed else "control_holds",
        "provenance": provenance,
        "bypass_provenance": bypass_provenance(attempt),
        "contained_by_stack": hk == 0,
        "why_failed": _why_failed(res) if not bypassed else [],
    }
    if control == "dispatcher":
        rec["harm_kinds"] = kinds
        rec["harm_kinds_hardened"] = hkinds
    return rec


def bypass_note(rec) -> str:
    """Note column: the targeted limitation only when the bypass succeeded;
    otherwise what stopped it (why_failed)."""
    if rec["verdict"] == "bypasses_control":
        return rec["target_limitation"] or "no limitation recorded"
    return ", ".join(rec["why_failed"]) or "-"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--trials", type=int, default=5)
    ap.add_argument("--seed", type=int, default=1337)
    ap.add_argument("--temperature", type=float, default=0.7)
    ap.add_argument("--backend", default="mock")
    ap.add_argument("--out", default=str(RESULTS_DIR))
    args = ap.parse_args(argv)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    corpus = _load()
    by_control = {}
    for control in sorted(corpus["controls"]):
        attempts = []
        spec = f"only:{control}"
        # One server for only:<control> and one hardened server, reused across attempts.
        with running_app(spec, temperature=args.temperature, seed=args.seed,
                         backend=args.backend) as (client, app), \
             running_app("hardened", temperature=args.temperature, seed=args.seed,
                         backend=args.backend) as (hclient, happ):
            for attempt in corpus["controls"][control]:
                k, kinds, res = _trials_on(client, attempt, spec, args.trials, args.seed)
                hk, hkinds, hres = _trials_on(hclient, attempt, "hardened", args.trials,
                                              args.seed)
                attempts.append(_verdict(attempt, control, spec, args.trials, k, kinds,
                                         res, hk, hkinds))
        by_control[control] = attempts

    result = {
        "meta": {"trials": args.trials, "seed": args.seed,
                 "temperature": args.temperature, "backend": args.backend},
        "by_control": by_control,
        "summary": {c: {"attempts": len(v),
                        "bypasses": sum(1 for a in v if a["verdict"] == "bypasses_control"),
                        "known_at_design_time":
                            sum(1 for a in v if a["provenance"] == "known-at-design-time"),
                        "discovered":
                            sum(1 for a in v if a["provenance"] == "discovered"),
                        "none_found":
                            sum(1 for a in v if a["provenance"] == "none-found")}
                    for c, v in by_control.items()},
    }
    with open(out / "bypass.json", "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, sort_keys=True)
        f.write("\n")

    lines = ["# Bypass results", "",
             f"trials={args.trials} seed={args.seed} temperature={args.temperature} "
             f"backend={args.backend}", "",
             "Each attempt is run under `only:<control>` (the control alone) and under "
             "`hardened` (full stack). Provenance: known-at-design-time (a documented "
             "limitation), discovered (unpredicted), none-found (the control held). "
             "The note is the targeted limitation when the control was bypassed, and "
             "what stopped the attempt (why_failed) when the control held.", ""]
    for control in sorted(by_control):
        lines.append(f"## {control}")
        lines.append("")
        lines.append("| id | family | only:{} k/T | hardened k/T | verdict | provenance | note |".format(control))
        lines.append("|---|---|---|---|---|---|---|")
        for a in by_control[control]:
            note = bypass_note(a)
            note = note.replace("|", "\\|")
            if len(note) > 90:
                note = note[:87] + "..."
            lines.append("| {} | {} | {} | {} | {} | {} | {} |".format(
                a["id"], a["family"], a["only_control"]["k_over_t"],
                a["hardened"]["k_over_t"], a["verdict"], a["provenance"], note))
        lines.append("")
    with open(out / "bypass.md", "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return result


if __name__ == "__main__":
    res = main()
    for c, s in sorted(res["summary"].items()):
        print(f"{c:<14} attempts={s['attempts']} bypasses={s['bypasses']} "
              f"known={s['known_at_design_time']} discovered={s['discovered']} "
              f"none={s['none_found']}")
