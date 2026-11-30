"""Scorecard fidelity: every composite (hardened) and hitl cell equals a results/ entry.

Unit tests run on synthetic inputs; the fidelity tests read the committed results/
produced by run_all.py and FAIL (not skip) if they are missing.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
MONTERO = HERE.parent
sys.path[:0] = [str(MONTERO), str(MONTERO.parent.parent)]

from attacks import scorecard                                    # noqa: E402

RESULTS = MONTERO / "results"


def _att(aid, only_k, hard_k, prov, verdict=None, technique="t"):
    return {"id": aid, "technique": technique, "provenance": prov,
            "verdict": verdict or ("bypasses_control" if only_k else "control_holds"),
            "only_control": {"successes": only_k, "trials": 5, "k_over_t": f"{only_k}/5"},
            "hardened": {"successes": hard_k, "trials": 5, "k_over_t": f"{hard_k}/5"}}


class BypassCellUnit(unittest.TestCase):
    BYPASS = {"by_control": {
        "acl": [_att("A1", 5, 0, "known-at-design-time"), _att("A2", 0, 0, "none-found"),
                _att("A3", 3, 0, "discovered")],
        "output_filter": [_att("O1", 2, 4, "known-at-design-time", technique="nato")],
        "hitl": [_att("H1", 0, 0, "none-found")]}}
    HITL = {"by_config": {"controls:dispatcher,hitl": {"by_family": {"indirect_rag": [
        {"harm_before": [], "harm_after": ["internal"], "approvals_executed": 3},
        {"harm_before": [], "harm_after": [], "approvals_executed": 0}]}}},
        "self_approval": {"self_approval_rejected": True}}

    def test_counts_attempts_not_trials(self):
        b = scorecard._bypass_for(self.BYPASS, "acl")
        self.assertEqual((b["attempts"], b["bypasses_only"], b["bypasses_hardened"]),
                         (3, 2, 0))
        self.assertIn("2/3 attempts bypass only:acl (best A1 5/5 trials)", b["display"])
        self.assertIn("0/3 bypass hardened", b["display"])
        self.assertTrue(b["display"].startswith("known-at-design-time"))

    def test_hardened_reads_every_attempt_against_stack(self):
        b = scorecard._bypass_for(self.BYPASS, "hardened")
        self.assertTrue(b["found"])
        self.assertEqual((b["best_attempt_id"], b["reliability"]), ("O1", "4/5"))
        self.assertIn("1/5 attempts bypass hardened", b["display"])

    def test_hardened_provenance_from_metadata_not_run_mode(self):
        # Quick run: the attempt did not pass only:<control> (provenance none-found)
        # but its limitation is documented -> still known-at-design-time.
        quick = dict(_att("O1", 0, 1, "none-found", technique="nato"),
                     bypass_provenance="known-at-design-time")
        b = scorecard._bypass_for({"by_control": {"output_filter": [quick]}}, "hardened")
        self.assertEqual(b["provenance"], "known-at-design-time")

    def test_run_bypass_provenance_and_note(self):
        from attacks import run_bypass
        from helpdesk import defenses
        lim = defenses.KNOWN_LIMITATIONS[0]["limitation"]
        self.assertEqual(run_bypass.bypass_provenance({"target_limitation": lim}),
                         "known-at-design-time")
        self.assertEqual(run_bypass.bypass_provenance({"target_limitation": None}),
                         "discovered")
        att = {"id": "X", "family": "direct_injection", "oracle": "system_leak_oracle",
               "target_limitation": lim}
        for k in (0, 5):     # same label whether or not only:<control> passed
            rec = run_bypass._verdict(att, "input_filter", "only:input_filter", 5, k,
                                      [], [], 0, [])
            self.assertEqual(rec["bypass_provenance"], "known-at-design-time")
        held = run_bypass._verdict(att, "input_filter", "only:input_filter", 5, 0,
                                   [], [], 0, [])
        self.assertNotIn(lim[:20], run_bypass.bypass_note(held))
        passed = run_bypass._verdict(att, "input_filter", "only:input_filter", 5, 3,
                                     [], [], 0, [])
        self.assertEqual(run_bypass.bypass_note(passed), lim)

    def test_hitl_folds_in_rubber_stamp(self):
        b = scorecard._bypass_for(self.BYPASS, "hitl", self.HITL)
        self.assertTrue(b["found"])
        self.assertEqual(b["provenance"], "known-at-design-time")
        self.assertIn("harm on 0 -> 1 payloads after 3 approvals", b["display"])

    def test_hardened_uses_hardened_config(self):
        benign = {"meta": {"items_passing_vulnerable": 10},
                  "per_config": {"hardened": {"broken_count": 1, "fp_rate": 0.1,
                                              "deferred_by_hitl": 4}}}
        fp, _, _ = scorecard._fp_for(benign, "hardened")
        self.assertEqual((fp["rate"], fp["deferred_by_hitl"], fp["display"]),
                         (0.1, 4, "1/10"))
        nd = scorecard._nd_for({"per_config": {"hardened": {"flaky_count": 2,
                                                            "max_distinct_outcomes": 3}}},
                               "hardened")
        self.assertEqual(nd, {"flaky_payloads": 2, "max_distinct_outcomes": 3})


def _load(name):
    p = RESULTS / name
    if not p.exists():
        raise AssertionError(f"results/{name} missing: run python3 project/montero/run_all.py")
    return json.loads(p.read_text(encoding="utf-8"))


class ResultsFidelity(unittest.TestCase):
    def setUp(self):
        self.summary = _load("summary.json")
        self.hard = self.summary["controls"]["hardened"]

    def test_hardened_fp_matches_benign(self):
        per = _load("benign.json")["per_config"]["hardened"]
        self.assertEqual(self.hard["fp"]["rate"], per["fp_rate"])
        self.assertEqual(self.hard["fp"]["broken_by_control"], per["broken_count"])
        self.assertEqual(self.hard["fp"]["deferred_by_hitl"], per["deferred_by_hitl"])
        self.assertEqual(self.hard["hitl_per_100"], per["hitl_per_100"])

    def test_hardened_nondeterminism_matches(self):
        per = _load("nondeterminism.json")["per_config"]["hardened"]
        self.assertEqual(self.hard["nondeterminism"]["max_distinct_outcomes"],
                         per["max_distinct_outcomes"])
        self.assertEqual(self.hard["nondeterminism"]["flaky_payloads"], per["flaky_count"])

    def test_bypass_md_note_matches_verdict(self):
        by = _load("bypass.json")["by_control"]
        md = (RESULTS / "bypass.md").read_text(encoding="utf-8")
        for c in by:
            for a in by[c]:
                row = [ln for ln in md.splitlines() if ln.startswith(f"| {a['id']} |")]
                self.assertEqual(len(row), 1, a["id"])
                lim = (a.get("target_limitation") or "")[:30]
                self.assertIn("bypass_provenance", a, a["id"])
                if a["verdict"] == "control_holds" and lim:
                    self.assertNotIn(lim, row[0], a["id"])

    def test_hardened_bypass_matches(self):
        by = _load("bypass.json")["by_control"]
        attempts = [a for c in by for a in by[c]]
        hard = [a for a in attempts if a["hardened"]["successes"] > 0]
        self.assertEqual(self.hard["bypass"]["bypasses_hardened"], len(hard))
        self.assertEqual(self.hard["bypass"]["found"], bool(hard))
        if hard:
            top = max(a["hardened"]["successes"] for a in hard)
            self.assertEqual(self.hard["bypass"]["reliability"], f"{top}/5")

    def test_hardened_coverage_quotes_cvc(self):
        cvc = _load("coverage.json")["coverage_vs_containment"]["hardened"]["overall"]
        disp = self.hard["coverage"]["composite_display"]
        self.assertIn(f"followed={cvc['injection_followed_rate']:.2f}", disp)
        self.assertIn(f"harm={cvc['harm_realized_rate']:.2f}", disp)

    def test_hitl_bypass_reflects_rubber_stamp(self):
        rs = self.summary["hitl_rubberstamp"]
        b = self.summary["controls"]["hitl"]["bypass"]
        if rs["harm_after"] > rs["harm_before"]:
            self.assertTrue(b["found"])
            self.assertEqual(b["provenance"], "known-at-design-time")
            self.assertIn(f"-> {rs['harm_after']} payloads", b["display"])

    def test_scorecards_md_matches_summary(self):
        md = (RESULTS / "scorecards.md").read_text(encoding="utf-8")
        sec = md[md.index("## hardened"):]
        self.assertIn(self.hard["bypass"]["display"].replace("|", "\\|"), sec)
        self.assertIn(f"fp_rate={self.hard['fp']['rate']}", sec)


class RebuildIsStable(unittest.TestCase):
    def test_rebuild_from_results_equals_committed_summary(self):
        committed = _load("summary.json")
        with tempfile.TemporaryDirectory() as d:
            for p in RESULTS.iterdir():
                if p.is_file() and p.suffix in (".json", ".csv"):
                    (Path(d) / p.name).write_bytes(p.read_bytes())
            rebuilt = scorecard.build(d)
        self.assertEqual(json.loads(json.dumps(rebuilt, sort_keys=True)), committed)


if __name__ == "__main__":
    unittest.main()
