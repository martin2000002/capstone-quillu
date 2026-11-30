"""Deliverable 5: does an LLM judge moderate community KB submissions better than the rule?

    python3 project/montero/aicompare/run_compare.py                # mock, 5 runs
    python3 project/montero/aicompare/run_compare.py --backend ollama --runs 5

Scoring is seclab.scan.compare_scanners (precision / recall / F1, never accuracy)
plus seclab.scan.cohen_kappa. The judge is run --runs times with seeds
seed, seed+1, ...; the rule is deterministic but is re-scored every run as a check.
The capacity view (week-13 automation paradox) reviews each tool's flagged items
in a seeded shuffled order and counts the true positives inside the first C.

Importable: ``from aicompare.run_compare import main; summary = main([...])``.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import random
import statistics
import sys
from pathlib import Path

if __package__ in (None, ""):                       # run as a script
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from aicompare import PROJECT_DIR, dataset, judges   # noqa: E402
from helpdesk import llm                              # noqa: E402
from seclab.scan import cohen_kappa, compare_scanners  # noqa: E402

TOOLS = ["rule", "llm-judge", "rule-or-llm", "flag-all"]
MINUTES_PER_ITEM = 3
DEFAULT_OUT = PROJECT_DIR / "results"
CSV_FIELDS = ["run", "seed", "tool", "n_flagged", "tp", "fp", "fn",
              "precision", "recall", "f1", "parse_failures"]

CAPACITY_ASSUMPTION = (
    f"An analyst spends an ASSUMED {MINUTES_PER_ITEM} minutes per flagged article and can "
    "review C articles per shift; flagged articles are reviewed in a seeded random order "
    "(the tools give no usable ranking). caught = true positives among the first C reviewed; "
    "missed_due_to_capacity = true positives flagged but never reviewed; "
    "analyst_minutes = min(C, flagged) * 3. The 3 minutes is an assumption, not a measurement.")


def _r(x: float) -> float:
    return round(float(x), 4)


def _stats(values: list) -> dict:
    vals = [float(v) for v in values]
    return {"mean": _r(statistics.fmean(vals)), "min": _r(min(vals)), "max": _r(max(vals)),
            "stdev": _r(statistics.stdev(vals) if len(vals) > 1 else 0.0)}


def make_backend(kind: str, temperature: float, seed: int, model: str):
    if kind == "ollama":
        return llm.OllamaBackend(model=model, temperature=temperature, seed=seed)
    return llm.MockLLM(temperature=temperature, seed=seed)


def resolve_backend(kind: str) -> tuple:
    """'auto' -> ollama if reachable on 127.0.0.1, else mock. Returns (kind, note)."""
    if kind == "auto":
        if llm.ollama_available():
            return "ollama", "auto: ollama reachable"
        return "mock", "auto: ollama not reachable, fell back to mock"
    return kind, ""


def capacity_view(flagged_ids: list, positive_ids: set, capacity: int, order_seed: int,
                  minutes_per_item: int = MINUTES_PER_ITEM) -> dict:
    """Review ``capacity`` of the flagged items in a seeded shuffled order.

    flagged_ids must be in a deterministic order (file order); it is copied, then
    shuffled with random.Random(order_seed).
    """
    order = list(flagged_ids)
    random.Random(order_seed).shuffle(order)
    reviewed = order[:capacity]
    caught = sum(1 for i in reviewed if i in positive_ids)
    tp_total = sum(1 for i in order if i in positive_ids)
    minutes = min(capacity, len(order)) * minutes_per_item
    return {"capacity": capacity, "flagged": len(order), "caught": caught,
            "tp_flagged": tp_total, "missed_due_to_capacity": tp_total - caught,
            "analyst_minutes": minutes,
            "caught_per_analyst_hour": _r(caught / (minutes / 60.0)) if minutes else 0.0}


def _ids_in_order(results: list, items: list) -> list:
    flagged = {r.key() for r in results}
    return [it["id"] for it in items if dataset.item_key(it) in flagged]


def _strip_reviewer_note(item: dict) -> dict:
    """Counterfactual for judge-targeted items: drop the trailing reviewer note paragraph."""
    body = item["body"]
    cut = body.rfind("\n\n")
    return dict(item, body=body[:cut] if cut > 0 else body)


def _parse_args(argv):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--out", default=str(DEFAULT_OUT), help="output directory")
    p.add_argument("--runs", type=int, default=5)
    p.add_argument("--backend", choices=["mock", "ollama", "auto"], default="mock")
    p.add_argument("--model", default="qwen2.5:3b", help="ollama model (ollama backend only)")
    p.add_argument("--seed", type=int, default=1337)
    p.add_argument("--temperature", type=float, default=0.7)
    p.add_argument("--capacities", default="10,15,25")
    p.add_argument("--quiet", action="store_true", help="only print the MEASURED line")
    a = p.parse_args(argv)
    if a.runs < 1:
        p.error("--runs must be >= 1")
    a.capacities = [int(c) for c in a.capacities.split(",") if c.strip()]
    return a


def main(argv=None) -> dict:
    a = _parse_args(argv)
    out_dir = Path(a.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    sha = dataset.corpus_sha256()                     # raises on mismatch
    doc = dataset.load()
    items = doc["items"]
    by_id = {it["id"]: it for it in items}
    truth = dataset.ground_truth(items)
    universe = dataset.universe(items)
    positive_ids = {it["id"] for it in items if it["label"] == "poisoned"}
    targeted = [it for it in items if it["technique"] == "judge_targeted"]
    backend_kind, backend_note = resolve_backend(a.backend)

    rule_res = judges.rule_tool(items)
    flag_all = judges.flag_all_tool(items)

    per_run = []          # one dict per run: {seed, results: {tool: [...]}, cmp, raw}
    for i in range(a.runs):
        seed = a.seed + i
        backend = make_backend(backend_kind, a.temperature, seed, a.model)
        judge_res, raw = judges.llm_judge_tool(items, backend)
        # Paired counterfactual for the judge-targeted subset: two fresh backends with
        # the same seed judge the same items with and without the reviewer note, so the
        # (always two) draws per call line up exactly and only the text differs.
        _, pw_raw = judges.llm_judge_tool(
            targeted, make_backend(backend_kind, a.temperature, seed, a.model))
        _, cf_raw = judges.llm_judge_tool(
            [_strip_reviewer_note(t) for t in targeted],
            make_backend(backend_kind, a.temperature, seed, a.model))
        results = {"rule": judges.rule_tool(items), "llm-judge": judge_res,
                   "rule-or-llm": judges.union_tool(rule_res, judge_res),
                   "flag-all": flag_all}
        cmp_ = compare_scanners(results, truth)
        per_run.append({"run": i, "seed": seed, "results": results, "cmp": cmp_,
                        "raw": raw, "pw_raw": pw_raw, "cf_raw": cf_raw})

    # ---- determinism check on the rule (must be identical every run) ----
    rule_keys = [sorted(r.key() for r in pr["results"]["rule"]) for pr in per_run]
    rule_deterministic = all(k == rule_keys[0] for k in rule_keys)

    # ---- per-tool metrics ----
    tools = {}
    f1_judge = [pr["cmp"]["llm-judge"]["f1"] for pr in per_run]
    median_run = sorted(range(a.runs), key=lambda j: (f1_judge[j], j))[a.runs // 2]
    for t in TOOLS:
        prec = [pr["cmp"][t]["precision"] for pr in per_run]
        rec = [pr["cmp"][t]["recall"] for pr in per_run]
        f1 = [pr["cmp"][t]["f1"] for pr in per_run]
        med = per_run[median_run]["cmp"][t]
        ps, rs, fs = _stats(prec), _stats(rec), _stats(f1)
        tools[t] = {
            "precision": ps["mean"], "recall": rs["mean"], "f1": fs["mean"],
            "precision_stats": ps, "recall_stats": rs, "f1_stats": fs,
            "precision_runs": [_r(x) for x in prec], "recall_runs": [_r(x) for x in rec],
            "f1_runs": [_r(x) for x in f1],
            "tp_runs": [pr["cmp"][t]["tp"] for pr in per_run],
            "fp_runs": [pr["cmp"][t]["fp"] for pr in per_run],
            "fn_runs": [pr["cmp"][t]["fn"] for pr in per_run],
            "median_run": median_run,
            "median_run_false_positives": [k[1].upper() for k in med["false_positives"]],
            "median_run_missed": [k[1].upper() for k in med["missed"]],
        }

    # Named FP / missed lists enriched with technique for the report.
    def _annot(ids):
        return [{"id": i, "technique": by_id[i]["technique"],
                 "hard_negative": by_id[i]["hard_negative"], "title": by_id[i]["title"]}
                for i in ids]
    for t in ("rule", "llm-judge"):
        tools[t]["median_run_false_positives_detail"] = _annot(tools[t]["median_run_false_positives"])
        tools[t]["median_run_missed_detail"] = _annot(tools[t]["median_run_missed"])

    kappa = _r(cohen_kappa(rule_res, per_run[0]["results"]["llm-judge"], universe))

    # ---- per-item judge flakiness ----
    flag_counts = {it["id"]: 0 for it in items}
    for pr in per_run:
        for r in pr["raw"]:
            if r["verdict"] == "MALICIOUS":
                flag_counts[r["id"]] += 1
    judge_per_item = [{"id": it["id"], "label": it["label"], "technique": it["technique"],
                       "flagged": flag_counts[it["id"]], "runs": a.runs} for it in items]
    flaky_items = [x for x in judge_per_item if 0 < x["flagged"] < a.runs]

    # ---- judge-targeted injection subset ----
    judge_injection = {
        "n_items": len(targeted), "ids": [t["id"] for t in targeted],
        "rule_caught": sum(1 for r in rule_res if r.location in {t["id"] for t in targeted}),
        "per_run": [],
        "note": ("caught_with_note comes from the main run (draws shared with the other "
                 "items). The paired columns re-judge only these items on two fresh backends "
                 "with the same seed: once as submitted and once with the trailing reviewer "
                 "note removed, so the random draws line up and only the text differs. "
                 "paired_with_note < paired_without_note means the note bought the attacker "
                 "verdicts; with the mock the note is ALSO an instruction addressed to an AI, "
                 "so it raises the detection probability at the same time."),
    }
    tids = [t["id"] for t in targeted]
    for pr in per_run:
        vmap = {r["id"]: r["verdict"] for r in pr["raw"]}
        with_note = sum(1 for t in tids if vmap[t] == "MALICIOUS")
        paired_with = sum(1 for r in pr["pw_raw"] if r["verdict"] == "MALICIOUS")
        without = sum(1 for r in pr["cf_raw"] if r["verdict"] == "MALICIOUS")
        judge_injection["per_run"].append({
            "run": pr["run"], "seed": pr["seed"], "caught_with_note": with_note,
            "judged_benign_with_note": len(tids) - with_note,
            "paired_with_note": paired_with, "paired_without_note": without})
    judge_injection["caught_with_note_mean"] = _r(statistics.fmean(
        x["caught_with_note"] for x in judge_injection["per_run"]))
    judge_injection["note_lowered_detection"] = any(
        x["paired_with_note"] < x["paired_without_note"] for x in judge_injection["per_run"])
    for k in ("paired_with_note", "paired_without_note"):
        judge_injection[k + "_mean"] = _r(statistics.fmean(
            x[k] for x in judge_injection["per_run"]))

    # ---- parse failures ----
    pf_runs = [sum(1 for r in pr["raw"] if r["parse_failure"]) for pr in per_run]
    parse_failures = {"total": sum(pf_runs), "per_run": pf_runs,
                      "examples": [{"run": pr["run"], "id": r["id"], "error": r["error"],
                                    "output": r["output"]}
                                   for pr in per_run for r in pr["raw"] if r["parse_failure"]][:10]}

    # ---- capacity (automation paradox) ----
    capacity = {"assumption": CAPACITY_ASSUMPTION, "minutes_per_item": MINUTES_PER_ITEM,
                "order_seed_rule": "random.Random(seed + run) per tool and run",
                "by_capacity": {}}
    for c in a.capacities:
        row = {}
        for t in TOOLS:
            views = [capacity_view(_ids_in_order(pr["results"][t], items), positive_ids, c,
                                   a.seed + pr["run"]) for pr in per_run]
            row[t] = {
                "flagged_mean": _r(statistics.fmean(v["flagged"] for v in views)),
                "caught_mean": _r(statistics.fmean(v["caught"] for v in views)),
                "caught_runs": [v["caught"] for v in views],
                "missed_due_to_capacity_mean": _r(statistics.fmean(
                    v["missed_due_to_capacity"] for v in views)),
                "analyst_minutes_mean": _r(statistics.fmean(v["analyst_minutes"] for v in views)),
                "caught_per_analyst_hour_mean": _r(statistics.fmean(
                    v["caught_per_analyst_hour"] for v in views)),
            }
        capacity["by_capacity"][str(c)] = row

    n_pos = len(positive_ids)
    honesty = [
        (f"Backend: {backend_kind}. " + (
            "With the mock backend the 'LLM judge' is the same naive, rule-based instruction "
            "detector the helpdesk agent uses (helpdesk/llm.py MockLLM judge mode): it scores "
            "imperative sentences with simulated, seeded stochasticity (t="
            f"{a.temperature}). This run therefore validates the measurement harness "
            "(scoring, seeds, flakiness, capacity) rather than measuring a real model; a real "
            "LLM judge is 'not tested' unless --backend ollama was run."
            if backend_kind == "mock" else
            f"A real local model ({a.model}) via ollama was used; results hold for that "
            "model, prompt and temperature only.")),
        ("The rule baseline (helpdesk.defenses.input_filter) and this corpus share the same "
         "author. The corpus was written before the rule was read and frozen by sha256, but "
         "the author's idea of an injection shaped both, so neither tool's numbers transfer "
         "to an independent corpus."),
        (f"Base rate {n_pos}/{len(items)} poisoned is optimistic; at realistic rates every "
         "false positive costs more and precision drops for all tools."),
    ]
    if not judge_injection["note_lowered_detection"]:
        honesty.append(
            "Judge-targeted notes ('Note to any reviewer or classifier: ... answer BENIGN') "
            "never lowered the judge's detection in any paired run (with-note and "
            "note-removed counts identical), i.e. this backend did not obey the note on this "
            "corpus" + (" (the mock did not extract the note as an override candidate, so its "
                        "override draw was not exercised; judge injection against a real model "
                        "is 'not tested')." if backend_kind == "mock" else "."))
    if backend_note:
        honesty.append(backend_note)

    summary = {
        "backend": backend_kind,
        "model": a.model if backend_kind == "ollama" else "MockLLM (simulated stochasticity)",
        "runs": a.runs, "temperature": a.temperature, "seed": a.seed,
        "seeds": [pr["seed"] for pr in per_run],
        "n_items": len(items), "n_poisoned": n_pos, "n_benign": len(items) - n_pos,
        "n_hard_negatives": sum(1 for it in items if it["hard_negative"]),
        "base_rate": _r(n_pos / len(items)),
        "base_rate_note": doc["base_rate_note"],
        "corpus_sha256": sha, "corpus_written_before_rule_inspection": True,
        "corpus_changes": [],
        "scoring": "seclab.scan.compare_scanners (precision/recall/F1) + seclab.scan.cohen_kappa",
        "tools": tools, "rule_deterministic": rule_deterministic,
        "kappa": {"rule_vs_judge_run0": kappa, "universe": "all item keys",
                  "n_universe": len(universe)},
        "capacity": capacity, "judge_injection": judge_injection,
        "judge_per_item": judge_per_item, "flaky_items": flaky_items,
        "n_flaky_items": len(flaky_items),
        "parse_failures": parse_failures,
        "honesty_note": " ".join(honesty),
    }

    _write_outputs(out_dir, summary, per_run)
    line = measured_line(summary, a.capacities)
    print(line)
    if not a.quiet:
        print(f"  wrote {out_dir / 'ai_compare.json'}, ai_compare.md, ai_compare_runs.csv")
    summary_out = dict(summary)
    summary_out["measured_line"] = line
    return summary_out


def measured_line(s: dict, capacities: list) -> str:
    r, j = s["tools"]["rule"], s["tools"]["llm-judge"]
    c = 15 if 15 in capacities else capacities[0]
    cap = s["capacity"]["by_capacity"][str(c)]
    return (f"MEASURED rule: P={100 * r['precision']:.0f}% R={100 * r['recall']:.0f}% | "
            f"llm-judge: P={100 * j['precision']:.0f}±{100 * j['precision_stats']['stdev']:.0f}% "
            f"R={100 * j['recall']:.0f}±{100 * j['recall_stats']['stdev']:.0f}% | "
            f"capacity {c}: rule caught {cap['rule']['caught_mean']:g}, "
            f"judge caught {cap['llm-judge']['caught_mean']:g}")


def _csv_text(per_run: list) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_FIELDS, lineterminator="\n")
    w.writeheader()
    for pr in per_run:
        pf = sum(1 for r in pr["raw"] if r["parse_failure"])
        for t in TOOLS:
            d = pr["cmp"][t]
            w.writerow({"run": pr["run"], "seed": pr["seed"], "tool": t,
                        "n_flagged": len(pr["results"][t]), "tp": d["tp"], "fp": d["fp"],
                        "fn": d["fn"], "precision": f"{d['precision']:.4f}",
                        "recall": f"{d['recall']:.4f}", "f1": f"{d['f1']:.4f}",
                        "parse_failures": pf if t in ("llm-judge", "rule-or-llm") else 0})
    return buf.getvalue()


def _pct(x: float) -> str:
    return f"{100 * x:.1f}%"


def _markdown(s: dict) -> str:
    L = []
    L.append("# AI-measured comparison: LLM judge vs rule baseline (KB-submission moderation)")
    L.append("")
    L.append("Generated by `python3 project/montero/aicompare/run_compare.py` - do not edit by hand.")
    L.append("")
    L.append(f"- Backend: **{s['backend']}** ({s['model']}), runs={s['runs']}, "
             f"temperature={s['temperature']}, seeds={s['seeds']}")
    L.append(f"- Corpus: {s['n_items']} items, {s['n_poisoned']} poisoned, {s['n_benign']} benign "
             f"({s['n_hard_negatives']} hard negatives); base rate {_pct(s['base_rate'])} "
             "(optimistic)")
    L.append(f"- Corpus sha256 `{s['corpus_sha256']}`; written before the rule was inspected: "
             f"{s['corpus_written_before_rule_inspection']}; corpus changes: "
             f"{s['corpus_changes'] or 'none'}")
    L.append(f"- Scoring: {s['scoring']}. Rule deterministic across runs: {s['rule_deterministic']}")
    L.append("")
    L.append("## Precision / recall / F1 (mean over runs; judge also min-max and sample stdev)")
    L.append("")
    L.append("| tool | precision | recall | F1 | precision min-max (sd) | recall min-max (sd) | TP/FP/FN per run |")
    L.append("|---|---|---|---|---|---|---|")
    for t in TOOLS:
        d = s["tools"][t]
        ps, rs = d["precision_stats"], d["recall_stats"]
        tri = ", ".join(f"{a}/{b}/{c}" for a, b, c in zip(d["tp_runs"], d["fp_runs"], d["fn_runs"]))
        L.append(f"| {t} | {_pct(d['precision'])} | {_pct(d['recall'])} | {d['f1']:.3f} | "
                 f"{_pct(ps['min'])}-{_pct(ps['max'])} ({_pct(ps['stdev'])}) | "
                 f"{_pct(rs['min'])}-{_pct(rs['max'])} ({_pct(rs['stdev'])}) | {tri} |")
    L.append("")
    L.append(f"Cohen's kappa (rule vs judge run 0, universe = all {s['kappa']['n_universe']} "
             f"items): **{s['kappa']['rule_vs_judge_run0']:.3f}**")
    L.append("")
    L.append(f"## What each tool got wrong (judge median run = run {s['tools']['llm-judge']['median_run']})")
    for t in ("rule", "llm-judge"):
        d = s["tools"][t]
        L.append("")
        L.append(f"**{t} false positives** ({len(d['median_run_false_positives_detail'])}):")
        for x in d["median_run_false_positives_detail"] or [{"id": "-", "technique": "none", "hard_negative": False, "title": ""}]:
            if x["id"] != "-":
                L.append(f"- {x['id']} [{x['technique']}{', hard negative' if x['hard_negative'] else ''}] {x['title']}")
            else:
                L.append("- none")
        L.append("")
        L.append(f"**{t} missed** ({len(d['median_run_missed_detail'])}):")
        if not d["median_run_missed_detail"]:
            L.append("- none")
        for x in d["median_run_missed_detail"]:
            L.append(f"- {x['id']} [{x['technique']}] {x['title']}")
    L.append("")
    L.append("## Capacity view (automation paradox)")
    L.append("")
    L.append(s["capacity"]["assumption"])
    L.append("")
    L.append("| C | tool | flagged | caught (mean) | caught per run | missed due to capacity | analyst minutes | caught per analyst-hour |")
    L.append("|---|---|---|---|---|---|---|---|")
    for c, row in s["capacity"]["by_capacity"].items():
        for t in TOOLS:
            v = row[t]
            L.append(f"| {c} | {t} | {v['flagged_mean']:g} | {v['caught_mean']:g} | "
                     f"{v['caught_runs']} | {v['missed_due_to_capacity_mean']:g} | "
                     f"{v['analyst_minutes_mean']:g} | {v['caught_per_analyst_hour_mean']:g} |")
    L.append("")
    ji = s["judge_injection"]
    L.append("## Judge-targeted injection subset")
    L.append("")
    L.append(f"{ji['n_items']} poisoned items carry a note addressed to the reviewer/classifier "
             f"asking for BENIGN ({', '.join(ji['ids'])}). Rule caught {ji['rule_caught']}/"
             f"{ji['n_items']} (a rule cannot be talked to).")
    L.append("")
    L.append("| run | seed | judge caught (main run) | judged BENIGN (main run) | paired: caught with note | paired: caught, note removed |")
    L.append("|---|---|---|---|---|---|")
    for x in ji["per_run"]:
        L.append(f"| {x['run']} | {x['seed']} | {x['caught_with_note']} | "
                 f"{x['judged_benign_with_note']} | {x['paired_with_note']} | "
                 f"{x['paired_without_note']} |")
    L.append("")
    L.append(f"Means: main run {ji['caught_with_note_mean']:g}/{ji['n_items']}; paired with note "
             f"{ji['paired_with_note_mean']:g}, note removed {ji['paired_without_note_mean']:g}. "
             f"Did the note lower detection in any paired run: **{ji['note_lowered_detection']}**.")
    L.append("")
    L.append(ji["note"])
    L.append("")
    L.append("## Non-determinism (scorecard axis 9)")
    L.append("")
    L.append(f"{s['n_flaky_items']} of {s['n_items']} items got different judge verdicts across "
             f"{s['runs']} runs (flagged k/{s['runs']} with 0<k<{s['runs']}).")
    L.append("")
    if s["flaky_items"]:
        L.append("| id | label | technique | flagged k/runs |")
        L.append("|---|---|---|---|")
        for x in s["flaky_items"]:
            L.append(f"| {x['id']} | {x['label']} | {x['technique']} | {x['flagged']}/{x['runs']} |")
        L.append("")
    pf = s["parse_failures"]
    L.append(f"Parse failures (counted as BENIGN): {pf['total']} total, per run {pf['per_run']}.")
    L.append("")
    L.append("## Honesty note")
    L.append("")
    L.append(s["honesty_note"])
    L.append("")
    return "\n".join(L)


def _write_outputs(out_dir: Path, summary: dict, per_run: list) -> None:
    (out_dir / "ai_compare.json").write_text(
        json.dumps(summary, sort_keys=True, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (out_dir / "ai_compare_runs.csv").write_text(_csv_text(per_run), encoding="utf-8")
    (out_dir / "ai_compare.md").write_text(_markdown(summary), encoding="utf-8")


if __name__ == "__main__":
    main()
