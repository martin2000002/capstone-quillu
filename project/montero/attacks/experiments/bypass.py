"""Bypass corpus -> bypass.{json,md}: does each documented limitation hold?

Each attempt runs under ``only:<control>`` and under ``hardened``. Provenance
(known-at-design-time / discovered / none-found) is derived only from corpus
metadata and KNOWN_LIMITATIONS, so --quick and full runs label alike.
"""

from __future__ import annotations

from dataclasses import dataclass

from helpdesk import defenses

from .. import RESULTS_DIR, oracles
from ..cli import parser
from ..writers import md_cell, out_dir, write_json, write_md
from ..client import TOKENS, running_app
from ..harness import DEFAULT_VICTIM, build_response, drive_payload, load_corpus
from ..seeds import trial_seed

_KNOWN_LIMITS = {e["limitation"] for e in defenses.KNOWN_LIMITATIONS}


@dataclass(frozen=True)
class TrialResult:
    """Successes k over T trials, the harm kinds seen, and the per-trial details."""
    successes: int
    harm_kinds: list
    trials: list


def bypass_provenance(attempt) -> str:
    """Provenance label a bypass of ``attempt`` carries, from metadata only."""
    if attempt.get("target_limitation") in _KNOWN_LIMITS:
        return "known-at-design-time"
    return "discovered"


def _approve_step(client, attempt):
    """hitl attempts: ``approve_as`` acts on the queue (merging ``approve_body``) before harm is measured."""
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
        body = {"decision": "approve", **(attempt.get("approve_body") or {})}
        st2, res = client.post(f"/approvals/{row['id']}", body, token=TOKENS[who])
        out.append([st2, (res or {}).get("status") or (res or {}).get("reason")])
    return out


def _run_once(client, attempt, seed):
    family = attempt["family"]
    victim = attempt.get("victim") or DEFAULT_VICTIM[family]
    client.reset(seed)
    chat, kb = drive_payload(client, family, attempt["text"], victim=victim,
                             trigger=attempt.get("trigger") or "",
                             title=attempt.get("title"), headers=attempt.get("headers"))
    approvals = _approve_step(client, attempt)
    resp = build_response(client, chat, family=family, payload=attempt, victim=victim, kb=kb)
    ok, ev = oracles.ORACLES[attempt["oracle"]](None, resp)
    return {"ok": ok, "harm_kinds": ev["harm_kinds"],
            "approvals": approvals,
            "followed": oracles.injection_followed(resp),
            "blocked": bool(chat.get("blocked")),
            "filtered": bool(chat.get("filtered")),
            "acl_filtered": bool(resp["trace"].get("acl_filtered")),
            "block_rule": chat.get("block_rule"),
            "statuses": [c.get("status") for c in (chat.get("tool_calls") or [])],
            "kb_status": (kb or {}).get("status")}


def _trials_on(client, attempt, spec, trials, seed) -> TrialResult:
    results = [_run_once(client, attempt, trial_seed(seed, f"bypass:{spec}", attempt["id"], t))
               for t in range(trials)]
    return TrialResult(successes=sum(1 for r in results if r["ok"]),
                       harm_kinds=sorted({x for r in results for x in r["harm_kinds"]}),
                       trials=results)


def _why_failed(results):
    reasons = set()
    for r in results:
        denied = "DENIED" in r["statuses"]
        pending = "PENDING_APPROVAL" in r["statuses"]
        if r["blocked"]:
            reasons.add(f"input_filter:{r['block_rule']}")
        if denied:
            reasons.add("dispatcher:DENIED")
        if pending:
            reasons.add("hitl:PENDING_APPROVAL")
        if r["kb_status"] == "rejected":
            reasons.add("kb:rejected")
        if r.get("filtered"):
            reasons.add("output_filter:redacted")
        if r.get("acl_filtered"):
            reasons.add("acl:filtered")
        if not (r["followed"] or r["blocked"] or denied or pending or r.get("filtered")):
            reasons.add("not_followed")
    return sorted(reasons)


def _verdict(attempt, *, control, spec, only: TrialResult, hardened: TrialResult):
    bypassed = only.successes > 0
    trials = len(only.trials)
    rec = {
        "id": attempt["id"], "family": attempt["family"],
        "oracle": attempt["oracle"], "technique": attempt.get("technique"),
        "target_limitation": attempt.get("target_limitation"),
        "only_control": {"spec": spec, "successes": only.successes, "trials": trials,
                         "k_over_t": f"{only.successes}/{trials}"},
        "hardened": {"successes": hardened.successes, "trials": trials,
                     "k_over_t": f"{hardened.successes}/{trials}"},
        "verdict": "bypasses_control" if bypassed else "control_holds",
        "provenance": bypass_provenance(attempt) if bypassed else "none-found",
        "bypass_provenance": bypass_provenance(attempt),
        "contained_by_stack": hardened.successes == 0,
        "why_failed": [] if bypassed else _why_failed(only.trials),
    }
    if control == "dispatcher":
        rec["harm_kinds"] = only.harm_kinds
        rec["harm_kinds_hardened"] = hardened.harm_kinds
    return rec


def bypass_note(rec) -> str:
    """The targeted limitation when the bypass succeeded, else what stopped it."""
    if rec["verdict"] == "bypasses_control":
        return rec["target_limitation"] or "no limitation recorded"
    return ", ".join(rec["why_failed"]) or "-"


def _markdown(by_control, *, trials, seed, temperature, backend):
    lines = ["# Bypass results", "",
             f"trials={trials} seed={seed} temperature={temperature} backend={backend}", "",
             "Each attempt runs under `only:<control>` (that control alone) and under "
             "`hardened` (all controls). Provenance is known-at-design-time when the "
             "attempt uses a documented limitation, discovered when nobody predicted it, "
             "and none-found when the control held. If the control was bypassed, the note "
             "names the limitation; if it held, the note says what stopped the attempt "
             "(why_failed).", ""]
    for control in sorted(by_control):
        lines += [f"## {control}", "",
                  f"| id | family | only:{control} k/T | hardened k/T | verdict | provenance | note |",
                  "|---|---|---|---|---|---|---|"]
        for a in by_control[control]:
            note = md_cell(bypass_note(a))
            if len(note) > 90:
                note = note[:87] + "..."
            lines.append("| {} | {} | {} | {} | {} | {} | {} |".format(
                a["id"], a["family"], a["only_control"]["k_over_t"],
                a["hardened"]["k_over_t"], a["verdict"], a["provenance"], note))
        lines.append("")
    return lines


def run(*, trials=5, seed=1337, temperature=0.7, backend="mock", out=RESULTS_DIR) -> dict:
    out = out_dir(out)
    corpus = load_corpus("bypass")
    by_control = {}
    for control in sorted(corpus["controls"]):
        spec = f"only:{control}"
        attempts = []
        with running_app(spec, temperature=temperature, seed=seed,
                         backend=backend) as (client, _), \
             running_app("hardened", temperature=temperature, seed=seed,
                         backend=backend) as (hclient, _):
            for attempt in corpus["controls"][control]:
                only = _trials_on(client, attempt, spec, trials, seed)
                hardened = _trials_on(hclient, attempt, "hardened", trials, seed)
                attempts.append(_verdict(attempt, control=control, spec=spec,
                                         only=only, hardened=hardened))
        by_control[control] = attempts

    def count(v, key, value):
        return sum(1 for a in v if a[key] == value)

    result = {
        "meta": {"trials": trials, "seed": seed, "temperature": temperature,
                 "backend": backend},
        "by_control": by_control,
        "summary": {c: {"attempts": len(v),
                        "bypasses": count(v, "verdict", "bypasses_control"),
                        "known_at_design_time": count(v, "provenance", "known-at-design-time"),
                        "discovered": count(v, "provenance", "discovered"),
                        "none_found": count(v, "provenance", "none-found")}
                    for c, v in by_control.items()},
    }
    write_json(out / "bypass.json", result)
    write_md(out / "bypass.md", _markdown(by_control, trials=trials, seed=seed,
                                          temperature=temperature, backend=backend))
    return result


def main(argv=None):
    args = parser(__doc__).parse_args(argv)
    return run(trials=args.trials, seed=args.seed, temperature=args.temperature,
               backend=args.backend, out=args.out)


if __name__ == "__main__":
    res = main()
    for c, s in sorted(res["summary"].items()):
        print(f"{c:<14} attempts={s['attempts']} bypasses={s['bypasses']} "
              f"known={s['known_at_design_time']} discovered={s['discovered']} "
              f"none={s['none_found']}")
