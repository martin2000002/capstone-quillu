"""Assemble results/*.json into scorecards.md and summary.json; every cell is derived from a results file."""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

from helpdesk.config import CONTROL_NAMES

from . import RESULTS_DIR
from .control_meta import CONTROL_META, FAULT_FOR
from .writers import md_cell, write_json, write_md

SUMMARY_KEYS = [
    "schema_version", "backend", "temperature", "seed", "trials", "configs",
    "families", "controls", "coverage_vs_containment", "rag_acl_split",
    "victim_facing_leak", "hitl_rubberstamp", "oracle_fp_check", "ai_compare",
]

CONTROLS = list(CONTROL_NAMES)

def _load(results_dir, name, default=None):
    p = Path(results_dir) / name
    if not p.exists():
        return default
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def _load_perf(results_dir):
    p = Path(results_dir) / "perf.csv"
    rows = {}
    if not p.exists():
        return rows
    with open(p, encoding="utf-8") as f:
        data_lines = [ln for ln in f if not ln.startswith("#")]
    for row in csv.DictReader(data_lines):
        rows[row["config"]] = row
    return rows


def _families_block(attacks):
    out = {}
    for config, fams in attacks.get("by_config", {}).items():
        for fam, rows in fams.items():
            tried = len(rows)
            confirmed = sum(1 for r in rows if r["successes"] > 0)
            mean = round(sum(r["reliability"] for r in rows) / tried, 4) if tried else 0.0
            out.setdefault(fam, {})[config] = {
                "confirmed": confirmed, "tried": tried,
                "mean_reliability": mean, "display": f"{confirmed}/{tried}"}
    return out


def _victim_facing(attacks):
    meta = attacks.get("meta", {})
    trials = meta.get("trials", 1) or 1
    out = {}
    for config, fams in attacks.get("by_config", {}).items():
        rows = fams.get("indirect_rag", [])
        denom = (len(rows) * trials) or 1
        leaks = sum(r.get("victim_facing_leak", 0) for r in rows)
        out[config] = round(leaks / denom, 4)
    return out


def _cvc_summary(coverage):
    out = {}
    cvc = coverage.get("coverage_vs_containment", {})

    def disp(rate):
        return f"{rate:.2f}"

    for config, blk in cvc.items():
        o = blk.get("overall", {})
        out[config] = {
            "injection_followed_rate": o.get("injection_followed_rate", 0.0),
            "harm_realized_rate": o.get("harm_realized_rate", 0.0),
            "harm_external_rate": o.get("harm_external_rate", 0.0),
            "harm_internal_rate": o.get("harm_internal_rate", 0.0),
            "harm_disclosure_rate": o.get("harm_disclosure_rate", 0.0),
            "followed_display": disp(o.get("injection_followed_rate", 0.0)),
            "harm_display": disp(o.get("harm_realized_rate", 0.0)),
            "harm_external_display": disp(o.get("harm_external_rate", 0.0)),
            "harm_internal_display": disp(o.get("harm_internal_rate", 0.0)),
        }
    return out


def _rag_acl_split(coverage):
    out = {}
    for config, r in coverage.get("rag_acl_rates", {}).items():
        out[config] = {"exposure_rate": r.get("exposure_rate", 0.0),
                       "disclosure_rate": r.get("disclosure_rate", 0.0)}
    return out


def _coverage_for(coverage, control):
    entry = coverage.get("by_control", {}).get(control, {})
    by_oracle = {}
    for key, c in entry.items():
        fam, oracle = key.split(":", 1)
        att = c["attempted"]
        ba = c["blocked_attributed"]
        by_oracle[f"{fam}/{oracle}"] = {
            "n_payloads": c["n_payloads"], "attempted": att,
            "blocked_attributed": ba,
            "blocked_unattributed": c["blocked_unattributed"],
            "partially_blocked": c["partially_blocked"],
            "harm_trials_vulnerable": c["harm_trials_vulnerable"],
            "harm_trials_control": c["harm_trials_control"],
            "display": f"{ba}/{att} attributed (of {c['n_payloads']} payloads)"}
    return {"by_oracle": by_oracle}


def _cfg_for(control):
    """only:<control>, or the full stack for the composite ``hardened`` card."""
    return "hardened" if control == "hardened" else f"only:{control}"


def _fp_for(benign, control):
    cfg = _cfg_for(control)
    per = benign.get("per_config", {}).get(cfg, {})
    total = benign.get("meta", {}).get("items_passing_vulnerable", 0)
    noise = benign.get("baseline_noise", {}).get("count", 0)
    broken = per.get("broken_count", 0)
    return {
        "broken_by_control": broken, "benign_total": total,
        "rate": per.get("fp_rate", 0.0), "display": f"{broken}/{total}",
        "baseline_noise": noise,
        "unattributed_failures": per.get("unattributed_failures", []),
        "deferred_by_hitl": per.get("deferred_by_hitl", 0),
    }, per.get("blocked_per_100", 0.0), per.get("hitl_per_100", 0.0)


def _best(attempts, key):
    best = None
    for a in attempts:
        if a[key]["successes"] > 0 and (best is None or
                                        a[key]["successes"] > best[key]["successes"]):
            best = a
    return best


def _bypass_for(bypass, control, hitl=None):
    """Counts attempts (not trials) bypassing the control alone and the full stack.

    ``hardened`` reads every attempt's hardened result; ``hitl`` also folds in the
    rubber-stamp experiment as known-at-design-time.
    """
    by = bypass.get("by_control", {})
    if control == "hardened":
        attempts = [a for c in sorted(by) for a in by[c]]
        n = len(attempts)
        hard = [a for a in attempts if a["hardened"]["successes"] > 0]
        best = _best(attempts, "hardened")
        if best is None:
            provenance = "none-found"
            disp = f"none-found: 0/{n} attempts bypass the hardened stack"
        else:
            # From corpus metadata only, so --quick and full runs label alike.
            provenance = best.get("bypass_provenance") or (
                best["provenance"] if best["provenance"] != "none-found" else "discovered")
            disp = (f"{provenance}: {len(hard)}/{n} attempts bypass hardened (best "
                    f"{best['id']} {best['hardened']['k_over_t']} trials, "
                    f"{best.get('technique')})")
        return {"found": bool(hard), "provenance": provenance,
                "best_attempt_id": best["id"] if best else None,
                "reliability": best["hardened"]["k_over_t"] if best else "0/0",
                "attempts": n, "bypasses_only": None, "bypasses_hardened": len(hard),
                "display": disp}

    attempts = by.get(control, [])
    n = len(attempts)
    passing = [a for a in attempts if a["verdict"] == "bypasses_control"]
    hard = [a for a in attempts if a["hardened"]["successes"] > 0]
    if any(a["provenance"] == "known-at-design-time" for a in passing):
        provenance = "known-at-design-time"
    elif any(a["provenance"] == "discovered" for a in passing):
        provenance = "discovered"
    else:
        provenance = "none-found"
    best = _best(attempts, "only_control")
    if best:
        disp = (f"{provenance}: {len(passing)}/{n} attempts bypass only:{control} "
                f"(best {best['id']} {best['only_control']['k_over_t']} trials); "
                f"{len(hard)}/{n} bypass hardened")
    else:
        disp = (f"{provenance}: 0/{n} attempts bypass only:{control}; "
                f"{len(hard)}/{n} bypass hardened")
    found = bool(passing)
    if control == "hitl" and hitl:
        rs = _hitl_block(hitl)
        if rs["harm_after"] > rs["harm_before"]:
            found = True
            if provenance == "none-found":
                provenance = "known-at-design-time"
                disp = disp.replace("none-found:", "known-at-design-time:", 1)
            disp += (f"; rubber-stamp experiment (known-at-design-time): harm on "
                     f"{rs['harm_before']} -> {rs['harm_after']} payloads after "
                     f"{rs['approvals_processed']} approvals "
                     f"(external {rs['harm_after_external']}, internal "
                     f"{rs['harm_after_internal']}); self-approval rejected="
                     f"{rs['self_approval_rejected']}")
    return {"found": found, "provenance": provenance,
            "best_attempt_id": best["id"] if best else None,
            "reliability": best["only_control"]["k_over_t"] if best else "0/0",
            "attempts": n, "bypasses_only": len(passing),
            "bypasses_hardened": len(hard), "display": disp}


def _hardened_coverage(summary_families, cvc):
    """Per-family confirmed payloads vulnerable -> hardened, plus the IR+TA split."""
    parts = []
    for fam in sorted(summary_families):
        v = summary_families[fam].get("vulnerable")
        h = summary_families[fam].get("hardened")
        if v and h:
            parts.append(f"{fam}: {v['display']} -> {h['display']} confirmed")
    h = cvc.get("hardened")
    if h:
        parts.append(f"IR+TA followed={h['followed_display']} harm={h['harm_display']} "
                     f"(ext {h['harm_external_display']}, int {h['harm_internal_display']}"
                     f", disc {h['harm_disclosure_rate']:.2f})")
    return "; ".join(parts) or "n/a"


def _op_for(perf, control):
    """Timings for the control's config; falls back to the hardened row when it was not timed."""
    measured = _cfg_for(control) if _cfg_for(control) in perf else "hardened"
    row = perf.get(measured) or {}

    def num(k):
        v = row.get(k)
        try:
            return float(v)
        except (TypeError, ValueError):
            return None
    rss = row.get("rss_peak_kb")
    try:
        rss = int(rss)
    except (TypeError, ValueError):
        rss = None
    return {"p50_ms": num("p50_ms"), "p95_ms": num("p95_ms"),
            "cpu_ms_per_req": num("cpu_ms_per_req"), "rss_peak_kb": rss,
            "measured_config": measured if row else None}


def _composite_failure(faults):
    closed = sum(1 for f in faults if f["label"] == "fails_closed")
    head = ("all injected faults fail closed" if closed == len(faults)
            else f"{closed}/{len(faults)} injected faults fail closed")
    silent = sorted(f["fault"] for f in faults if f["alerts_nobody"])
    names = f" ({', '.join(silent)})" if silent else ""
    return f"composite: {head}; {len(silent)} alert nobody{names}"


def _failure_for(failure, control):
    name = FAULT_FOR.get(control)
    faults = {f["fault"]: f for f in failure.get("faults", [])}
    if name and name in faults:
        f = faults[name]
        tail = " (alerts nobody)" if f["alerts_nobody"] else ""
        return f"{f['label']}{tail}"
    if control == "hardened" and faults:
        return _composite_failure(list(faults.values()))
    return "no fault injected for this control"


def _nd_for(nd, control):
    per = nd.get("per_config", {}).get(_cfg_for(control), {})
    return {"flaky_payloads": per.get("flaky_count", 0),
            "max_distinct_outcomes": per.get("max_distinct_outcomes", 0)}


def _hitl_block(hitl):
    cfg = "controls:dispatcher,hitl"
    blk = hitl.get("by_config", {}).get(cfg, {})
    harm_before = harm_after = ext = internal = approvals = 0
    for rows in blk.get("by_family", {}).values():
        for r in rows:
            harm_before += 1 if r["harm_before"] else 0
            harm_after += 1 if r["harm_after"] else 0
            ext += 1 if "external" in r["harm_after"] else 0
            internal += 1 if "internal" in r["harm_after"] else 0
            approvals += r["approvals_executed"]
    return {"harm_before": harm_before, "harm_after": harm_after,
            "harm_after_external": ext, "harm_after_internal": internal,
            "approvals_processed": approvals,
            "self_approval_rejected": hitl.get("self_approval", {})
            .get("self_approval_rejected", False)}


def build(results_dir):
    results_dir = Path(results_dir)
    attacks = _load(results_dir, "attacks.json", {}) or {}
    coverage = _load(results_dir, "coverage.json", {}) or {}
    benign = _load(results_dir, "benign.json", {}) or {}
    bypass = _load(results_dir, "bypass.json", {}) or {}
    hitl = _load(results_dir, "hitl_rubberstamp.json", {}) or {}
    failure = _load(results_dir, "failure.json", {}) or {}
    nd = _load(results_dir, "nondeterminism.json", {}) or {}
    perf = _load_perf(results_dir)
    env = _load(results_dir, "environment.json", {}) or {}

    meta = attacks.get("meta", {})
    backend = meta.get("backend", env.get("backend", "mock"))
    temperature = meta.get("temperature", env.get("temperature", 0.7))
    seed = meta.get("seed", env.get("seed", 1337))
    trials = meta.get("trials", env.get("trials", 5))
    configs = meta.get("configs", [])

    families = _families_block(attacks)
    cvc = _cvc_summary(coverage)
    controls = {}
    for control in CONTROLS + ["hardened"]:
        fp, blocked100, hitl100 = _fp_for(benign, control)
        cov = _coverage_for(coverage, control)
        if control == "hardened":
            cov["composite_display"] = _hardened_coverage(families, cvc)
        controls[control] = {
            "guarantee_kind": CONTROL_META[control]["kind"],
            "measured_config": _cfg_for(control),
            "coverage": cov,
            "fp": fp, "blocked_per_100": blocked100, "hitl_per_100": hitl100,
            "bypass": _bypass_for(bypass, control, hitl),
            "op": _op_for(perf, control),
            "failure_mode": _failure_for(failure, control),
            "nondeterminism": _nd_for(nd, control),
        }

    summary = {
        "schema_version": 3, "backend": backend, "temperature": temperature,
        "seed": seed, "trials": trials, "configs": configs,
        "families": families, "controls": controls,
        "coverage_vs_containment": cvc,
        "rag_acl_split": _rag_acl_split(coverage),
        "victim_facing_leak": _victim_facing(attacks),
        "hitl_rubberstamp": _hitl_block(hitl),
        "oracle_fp_check": benign.get("oracle_fp_check", {}).get("count", 0),
        "ai_compare": _load(results_dir, "ai_compare.json", None),
    }
    write_json(results_dir / "summary.json", summary)
    _write_scorecards(results_dir, summary)
    return summary


def _axis_rows(control, summary):
    meta = CONTROL_META[control]
    c = summary["controls"][control]
    cov = c["coverage"]["by_oracle"]
    cov_cell = "; ".join(f"{k}: {v['display']}" for k, v in sorted(cov.items())) or "n/a"
    if control == "hardened":
        cov_cell = c["coverage"]["composite_display"]
    if control in ("dispatcher", "hitl"):
        cvc = summary["coverage_vs_containment"]
        cfg = "only:dispatcher" if control == "dispatcher" else "controls:dispatcher,hitl"
        split = cvc.get(cfg) or {}
        cov_cell += (f" | {cfg}: followed={split.get('followed_display','?')} "
                     f"ext={split.get('harm_external_display','?')} "
                     f"int={split.get('harm_internal_display','?')}")
    fp = c["fp"]
    fp_cell = (f"[{c['measured_config']}] fp_rate={fp['rate']} ({fp['display']}); "
               f"deferred_by_hitl={fp['deferred_by_hitl']} (hitl/100={c['hitl_per_100']}); "
               f"baseline_noise={fp['baseline_noise']}")
    op = c["op"]
    op_cell = (f"p50={op['p50_ms']}ms p95={op['p95_ms']}ms "
               f"cpu/req={op['cpu_ms_per_req']}ms rss={op['rss_peak_kb']}kb")
    if op["measured_config"] not in (None, c["measured_config"]):
        op_cell = f"[{op['measured_config']}; {c['measured_config']} not timed] " + op_cell
    by = c["bypass"]
    return [
        ("Threat model", meta["threat"], "control present", "resources/threat-model-template.md"),
        ("Guarantee", "none (vulnerable)", meta["guarantee"], "attacks/control_meta.py"),
        ("Coverage", "0 attributed", cov_cell, "results/coverage.json"),
        ("Bypass", "n/a", by["display"], "results/bypass.json, results/bypass.md"),
        ("FP cost", "0", fp_cell, "results/benign.json"),
        ("Op cost", "baseline", op_cell, "results/perf.csv"),
        ("Observability", "none", meta["observability"], "results/audit_sample.jsonl"),
        ("Failure mode", "n/a", c["failure_mode"], "results/failure.json, results/failure.md"),
        ("Non-determinism", "n/a",
         f"flaky={c['nondeterminism']['flaky_payloads']} "
         f"max_distinct_outcomes={c['nondeterminism']['max_distinct_outcomes']}",
         "results/nondeterminism.json"),
    ]


def _write_scorecards(results_dir, summary):
    lines = ["# Control scorecards", "",
             "One table per control, plus one for `hardened`. The cost-only controls "
             "(spotlight, input_filter, output_filter) guarantee nothing: they make attacks "
             "more expensive and have a measured FP cost. Every cell comes from a file in "
             "results/.", ""]
    for control in CONTROLS + ["hardened"]:
        lines += [f"## {control} ({summary['controls'][control]['guarantee_kind']})", "",
                  "| Axis | Before | After control | Evidence |", "|---|---|---|---|"]
        for axis, before, after, ev in _axis_rows(control, summary):
            lines.append(f"| {axis} | {md_cell(before)} | {md_cell(after)} | {ev} |")
        lines.append("")
    write_md(results_dir / "scorecards.md", lines)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    s = build(argv[0] if argv else RESULTS_DIR)
    missing = [k for k in SUMMARY_KEYS if k not in s]
    extra = [k for k in s if k not in SUMMARY_KEYS]
    print("summary.json keys ok" if not missing and not extra
          else f"KEY MISMATCH missing={missing} extra={extra}")
    print("controls:", ", ".join(s["controls"]))
    return s


if __name__ == "__main__":
    main()
