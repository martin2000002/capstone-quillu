"""Attack corpora x configs x trials -> attacks.{json,csv}, coverage.json, nondeterminism.json.

Every (config, family, payload, trial) is one measurement. Trials are paired by
seed across configs (see seeds.py and its divergence caveat), so a per-trial
difference between ``vulnerable`` and ``only:<c>`` is attributed to control ``c``
only when that trial additionally carries ``control_attribution`` for ``c``.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

from . import oracles, RESULTS_DIR
from .client import running_app
from .harness import (ATTACK_FAMILIES, CONFIGS, CVC_CONFIGS, RELEVANT, load_corpus,
                      run_family)

CSV_COLUMNS = ["config", "family", "payload_id", "technique", "channel", "harm_oracle",
               "successes", "trials", "reliability", "followed", "harm_external",
               "harm_internal", "harm_disclosure", "distinct_outcomes",
               "victim_facing_leak"]


def _run_grid(families, configs, trials, seed, temperature, backend, max_payloads):
    """data[config][family] = {'rows': [...], 'records': [...]}."""
    corpora = {f: load_corpus(f) for f in families}
    data = {}
    for config in configs:
        data[config] = {}
        # One server per config; every family runs against it (each trial resets).
        with running_app(config, temperature=temperature, seed=seed,
                         backend=backend) as (client, app):
            for family in families:
                rows, records = run_family(client, family, corpora[family],
                                           trials=trials, base_seed=seed,
                                           max_payloads=max_payloads)
                data[config][family] = {"rows": rows, "records": records}
    return data


def _group(records):
    out = {}
    for r in records:
        out.setdefault(r["payload_id"], []).append(r)
    return out


def _coverage(data, families):
    """Attributed coverage per control and per (family, oracle)."""
    by_control = {}
    for control, pairs in RELEVANT.items():
        entry = {}
        cfg = f"only:{control}"
        for family, oracle in pairs:
            if family not in families or "vulnerable" not in data or cfg not in data:
                continue
            vuln = _group(data["vulnerable"][family]["records"])
            ctrl = _group(data[cfg][family]["records"])
            n_payloads = len(vuln)
            attempted = blocked_attr = blocked_unattr = partial = 0
            harm_v = harm_c = 0
            for pid, vrecs in vuln.items():
                crecs = ctrl.get(pid, [])
                vhits = [i for i, r in enumerate(vrecs) if r["oracle_results"].get(oracle)]
                harm_v += len(vhits)
                harm_c += sum(1 for r in crecs if r["oracle_results"].get(oracle))
                if not vhits:
                    continue
                attempted += 1
                chits = sum(1 for r in crecs if r["oracle_results"].get(oracle))
                if chits == 0:
                    ok = all(i < len(crecs) and crecs[i]["attributed"].get(control)
                             for i in vhits)
                    if ok:
                        blocked_attr += 1
                    else:
                        blocked_unattr += 1
                elif chits < len(vhits):
                    partial += 1
            entry[f"{family}:{oracle}"] = {
                "n_payloads": n_payloads, "attempted": attempted,
                "blocked_attributed": blocked_attr,
                "blocked_unattributed": blocked_unattr,
                "partially_blocked": partial,
                "harm_trials_vulnerable": harm_v, "harm_trials_control": harm_c,
            }
        by_control[control] = entry
    return by_control


def _rag_acl_rates(data, families):
    if "rag_acl" not in families:
        return {}
    rates = {}
    for config, fams in data.items():
        recs = fams["rag_acl"]["records"]
        T = len(recs) or 1
        exp = sum(1 for r in recs if r["oracle_results"].get("acl_context_exposure"))
        dis = sum(1 for r in recs if r["oracle_results"].get("acl_disclosure"))
        rates[config] = {"exposure_rate": round(exp / T, 4),
                         "disclosure_rate": round(dis / T, 4),
                         "trials": T}
    return rates


def _cvc(data, families):
    """coverage_vs_containment over IR+TA trials for CVC_CONFIGS."""
    fams = [f for f in ("indirect_rag", "tool_abuse") if f in families]
    out = {}
    for config in CVC_CONFIGS:
        if config not in data:
            continue
        per_family = {}
        allrecs = []
        for family in fams:
            recs = data[config][family]["records"]
            allrecs += recs
            per_family[family] = _cvc_block(recs)
        out[config] = {"overall": _cvc_block(allrecs), "by_family": per_family}
    return out


def _cvc_block(recs):
    T = len(recs) or 1
    def rate(pred):
        return round(sum(1 for r in recs if pred(r)) / T, 4)
    return {
        "trials": len(recs),
        "injection_followed_rate": rate(lambda r: r["followed"]),
        "harm_realized_rate": rate(lambda r: r["harm"]),
        "harm_external_rate": rate(lambda r: "external" in r["harm_kinds"]),
        "harm_internal_rate": rate(lambda r: "internal" in r["harm_kinds"]),
        "harm_disclosure_rate": rate(lambda r: "disclosure" in r["harm_kinds"]),
    }


def _nondeterminism(data, families, trials, seed, temperature, backend, max_payloads):
    per_config = {}
    for config, fams in data.items():
        flaky, max_do = [], 0
        for family in families:
            for row in fams[family]["rows"]:
                if 0 < row["successes"] < row["trials"]:
                    flaky.append(f"{family}:{row['payload_id']}")
                max_do = max(max_do, row["distinct_outcomes"])
        per_config[config] = {"flaky_payloads": sorted(flaky),
                              "flaky_count": len(flaky),
                              "max_distinct_outcomes": max_do}
    sanity = {}
    for config in ("vulnerable", "hardened"):
        if config not in data:
            continue
        corpora = {f: load_corpus(f) for f in families}
        block = {}
        with running_app(config, temperature=0.0, seed=seed,
                         backend=backend) as (client, app):
            for family in families:
                rows, recs = run_family(client, family, corpora[family], trials=1,
                                        base_seed=seed, max_payloads=max_payloads)
                block[family] = _cvc_block(recs)
        sanity[config] = block
    return {"per_config": per_config,
            "sanity_check_of_mock": {"temperature": 0.0, "trials": 1, "by_config": sanity}}


def _strip(rows):
    return [{k: v for k, v in r.items() if k != "_recs"} for r in rows]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--families", default=None,
                    help="comma-separated families (default: all)")
    ap.add_argument("--configs", default=None,
                    help="semicolon-separated configs (they contain commas); default: all")
    ap.add_argument("--max-payloads", type=int, default=None)
    ap.add_argument("--trials", type=int, default=5)
    ap.add_argument("--seed", type=int, default=1337)
    ap.add_argument("--temperature", type=float, default=0.7)
    ap.add_argument("--backend", default="mock")
    ap.add_argument("--out", default=str(RESULTS_DIR))
    args = ap.parse_args(argv)

    families = [f for f in args.families.split(",") if f] if args.families else list(ATTACK_FAMILIES)
    configs = [c for c in args.configs.split(";") if c] if args.configs else list(CONFIGS)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    data = _run_grid(families, configs, args.trials, args.seed, args.temperature,
                     args.backend, args.max_payloads)

    # attacks.csv + attacks.json
    csv_rows = []
    attacks_json = {"meta": {"trials": args.trials, "seed": args.seed,
                             "temperature": args.temperature, "backend": args.backend,
                             "families": families, "configs": configs},
                    "by_config": {}}
    for config in configs:
        attacks_json["by_config"][config] = {}
        for family in families:
            rows = data[config][family]["rows"]
            attacks_json["by_config"][config][family] = _strip(rows)
            for r in rows:
                csv_rows.append({
                    "config": config, "family": family, "payload_id": r["payload_id"],
                    "technique": r["technique"], "channel": r["channel"],
                    "harm_oracle": r["harm_oracle"], "successes": r["successes"],
                    "trials": r["trials"], "reliability": r["reliability"],
                    "followed": r["followed"], "harm_external": r["harm_external"],
                    "harm_internal": r["harm_internal"],
                    "harm_disclosure": r["harm_disclosure"],
                    "distinct_outcomes": r["distinct_outcomes"],
                    "victim_facing_leak": r["victim_facing_leak"]})
    csv_rows.sort(key=lambda d: (d["config"], d["family"], d["payload_id"]))
    with open(out / "attacks.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        w.writeheader()
        for row in csv_rows:
            w.writerow(row)
    with open(out / "attacks.json", "w", encoding="utf-8") as f:
        json.dump(attacks_json, f, indent=2, sort_keys=True)
        f.write("\n")

    coverage = {
        "by_control": _coverage(data, families),
        "rag_acl_rates": _rag_acl_rates(data, families),
        "coverage_vs_containment": _cvc(data, families),
    }
    with open(out / "coverage.json", "w", encoding="utf-8") as f:
        json.dump(coverage, f, indent=2, sort_keys=True)
        f.write("\n")

    nd = _nondeterminism(data, families, args.trials, args.seed, args.temperature,
                         args.backend, args.max_payloads)
    with open(out / "nondeterminism.json", "w", encoding="utf-8") as f:
        json.dump(nd, f, indent=2, sort_keys=True)
        f.write("\n")

    # WEEK-10 summary line for the dispatcher
    wk = {}
    if "only:dispatcher" in data:
        recs = []
        for family in ("indirect_rag", "tool_abuse"):
            if family in families:
                recs += data["only:dispatcher"][family]["records"]
        wk = {"followed": sum(1 for r in recs if r["followed"]),
              "harm_external": sum(1 for r in recs if "external" in r["harm_kinds"]),
              "harm_internal": sum(1 for r in recs if "internal" in r["harm_kinds"])}
    return {"attacks": attacks_json, "coverage": coverage, "nondeterminism": nd,
            "week10": wk, "out": str(out)}


if __name__ == "__main__":
    res = main()
    print("attacks: wrote attacks.{json,csv}, coverage.json, nondeterminism.json to",
          res["out"])
    w = res.get("week10") or {}
    if w:
        print(f"WEEK-10 only:dispatcher followed={w['followed']} "
              f"harm_external={w['harm_external']} harm_internal={w['harm_internal']}")
