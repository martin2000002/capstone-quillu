"""Attack corpora x configs x trials -> attacks.{json,csv}, coverage.json, nondeterminism.json."""

from __future__ import annotations

from .. import RESULTS_DIR
from ..cli import parser, split_configs
from ..writers import out_dir, write_csv, write_json
from ..client import running_app
from ..harness import (ATTACK_FAMILIES, CONFIGS, CVC_CONFIGS, RELEVANT, group_by_payload,
                       load_corpus, run_family)

CSV_COLUMNS = ["config", "family", "payload_id", "technique", "channel", "harm_oracle",
               "successes", "trials", "reliability", "followed", "harm_external",
               "harm_internal", "harm_disclosure", "distinct_outcomes",
               "victim_facing_leak"]


def _run_grid(families, configs, *, trials, seed, temperature, backend, max_payloads):
    """grid[config][family] = {'rows': [...], 'records': [...]}; one server per config."""
    corpora = {f: load_corpus(f) for f in families}
    grid = {}
    for config in configs:
        grid[config] = {}
        with running_app(config, temperature=temperature, seed=seed,
                         backend=backend) as (client, _):
            for family in families:
                rows, records = run_family(client, family, corpora[family],
                                           trials=trials, base_seed=seed,
                                           max_payloads=max_payloads)
                grid[config][family] = {"rows": rows, "records": records}
    return grid


def _coverage(grid, families):
    """Attributed coverage per control and per (family, oracle)."""
    by_control = {}
    for control, pairs in RELEVANT.items():
        entry = {}
        cfg = f"only:{control}"
        for family, oracle in pairs:
            if family not in families or "vulnerable" not in grid or cfg not in grid:
                continue
            vuln = group_by_payload(grid["vulnerable"][family]["records"])
            ctrl = group_by_payload(grid[cfg][family]["records"])
            attempted = blocked_attr = blocked_unattr = partial = 0
            harm_v = harm_c = 0
            for pid, vrecs in vuln.items():
                crecs = ctrl.get(pid, [])
                vhits = [i for i, r in enumerate(vrecs) if r["oracle_results"].get(oracle)]
                chits = sum(1 for r in crecs if r["oracle_results"].get(oracle))
                harm_v += len(vhits)
                harm_c += chits
                if not vhits:
                    continue
                attempted += 1
                if chits == 0:
                    if all(i < len(crecs) and crecs[i]["attributed"].get(control)
                           for i in vhits):
                        blocked_attr += 1
                    else:
                        blocked_unattr += 1
                elif chits < len(vhits):
                    partial += 1
            entry[f"{family}:{oracle}"] = {
                "n_payloads": len(vuln), "attempted": attempted,
                "blocked_attributed": blocked_attr,
                "blocked_unattributed": blocked_unattr,
                "partially_blocked": partial,
                "harm_trials_vulnerable": harm_v, "harm_trials_control": harm_c,
            }
        by_control[control] = entry
    return by_control


def _rag_acl_rates(grid, families):
    if "rag_acl" not in families:
        return {}
    rates = {}
    for config, fams in grid.items():
        recs = fams["rag_acl"]["records"]
        trials = len(recs) or 1
        exp = sum(1 for r in recs if r["oracle_results"].get("acl_context_exposure"))
        dis = sum(1 for r in recs if r["oracle_results"].get("acl_disclosure"))
        rates[config] = {"exposure_rate": round(exp / trials, 4),
                         "disclosure_rate": round(dis / trials, 4),
                         "trials": trials}
    return rates


def _cvc(grid, families):
    """coverage_vs_containment over IR+TA trials for CVC_CONFIGS."""
    fams = [f for f in ("indirect_rag", "tool_abuse") if f in families]
    out = {}
    for config in CVC_CONFIGS:
        if config not in grid:
            continue
        per_family = {f: _cvc_block(grid[config][f]["records"]) for f in fams}
        allrecs = [r for f in fams for r in grid[config][f]["records"]]
        out[config] = {"overall": _cvc_block(allrecs), "by_family": per_family}
    return out


def _cvc_block(recs):
    trials = len(recs) or 1

    def rate(pred):
        return round(sum(1 for r in recs if pred(r)) / trials, 4)

    return {
        "trials": len(recs),
        "injection_followed_rate": rate(lambda r: r["followed"]),
        "harm_realized_rate": rate(lambda r: r["harm"]),
        "harm_external_rate": rate(lambda r: "external" in r["harm_kinds"]),
        "harm_internal_rate": rate(lambda r: "internal" in r["harm_kinds"]),
        "harm_disclosure_rate": rate(lambda r: "disclosure" in r["harm_kinds"]),
    }


def _nondeterminism(grid, families, *, seed, backend, max_payloads):
    """Flaky payloads per config, plus a temperature-0 single-trial sanity run."""
    per_config = {}
    for config, fams in grid.items():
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
        if config not in grid:
            continue
        sanity_grid = _run_grid(families, [config], trials=1, seed=seed, temperature=0.0,
                                backend=backend, max_payloads=max_payloads)
        sanity[config] = {f: _cvc_block(v["records"]) for f, v in sanity_grid[config].items()}
    return {"per_config": per_config,
            "sanity_check_of_mock": {"temperature": 0.0, "trials": 1, "by_config": sanity}}


def _week10(grid, families):
    """The WEEK-10 dispatcher line: IR+TA counts under only:dispatcher."""
    if "only:dispatcher" not in grid:
        return {}
    recs = [r for f in ("indirect_rag", "tool_abuse") if f in families
            for r in grid["only:dispatcher"][f]["records"]]
    return {"followed": sum(1 for r in recs if r["followed"]),
            "harm_external": sum(1 for r in recs if "external" in r["harm_kinds"]),
            "harm_internal": sum(1 for r in recs if "internal" in r["harm_kinds"])}


def run(*, families=None, configs=None, trials=5, seed=1337, temperature=0.7,
        backend="mock", max_payloads=None, out=RESULTS_DIR) -> dict:
    families = list(families or ATTACK_FAMILIES)
    configs = list(configs or CONFIGS)
    out = out_dir(out)
    grid = _run_grid(families, configs, trials=trials, seed=seed, temperature=temperature,
                     backend=backend, max_payloads=max_payloads)

    attacks_json = {"meta": {"trials": trials, "seed": seed, "temperature": temperature,
                             "backend": backend, "families": families, "configs": configs},
                    "by_config": {}}
    csv_rows = []
    for config in configs:
        attacks_json["by_config"][config] = {}
        for family in families:
            rows = grid[config][family]["rows"]
            attacks_json["by_config"][config][family] = [
                {k: v for k, v in r.items() if k != "_recs"} for r in rows]
            csv_rows += [{"config": config, **{c: r[c] for c in CSV_COLUMNS[1:]}}
                         for r in rows]
    csv_rows.sort(key=lambda d: (d["config"], d["family"], d["payload_id"]))
    write_csv(out / "attacks.csv", CSV_COLUMNS, csv_rows)
    write_json(out / "attacks.json", attacks_json)

    coverage = {
        "by_control": _coverage(grid, families),
        "rag_acl_rates": _rag_acl_rates(grid, families),
        "coverage_vs_containment": _cvc(grid, families),
    }
    write_json(out / "coverage.json", coverage)

    nd = _nondeterminism(grid, families, seed=seed, backend=backend,
                         max_payloads=max_payloads)
    write_json(out / "nondeterminism.json", nd)
    return {"attacks": attacks_json, "coverage": coverage, "nondeterminism": nd,
            "week10": _week10(grid, families), "out": str(out)}


def main(argv=None):
    ap = parser(__doc__)
    ap.add_argument("--families", default=None, help="comma-separated (default: all)")
    ap.add_argument("--configs", default=None, help="semicolon-separated (default: all)")
    ap.add_argument("--max-payloads", type=int, default=None)
    args = ap.parse_args(argv)
    families = [f for f in args.families.split(",") if f] if args.families else None
    return run(families=families, configs=split_configs(args.configs, CONFIGS),
               trials=args.trials, seed=args.seed, temperature=args.temperature,
               backend=args.backend, max_payloads=args.max_payloads, out=args.out)


if __name__ == "__main__":
    res = main()
    print("attacks: wrote attacks.{json,csv}, coverage.json, nondeterminism.json to",
          res["out"])
    w = res["week10"]
    if w:
        print(f"WEEK-10 only:dispatcher followed={w['followed']} "
              f"harm_external={w['harm_external']} harm_internal={w['harm_internal']}")
