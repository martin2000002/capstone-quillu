"""WP4 tests: structure and honesty checks on the report package. stdlib unittest."""

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]          # project/montero
REPO = ROOT.parents[1]
REPORT = ROOT / "REPORT.md"
THREAT = ROOT / "threat-model.md"
AI_LOG = ROOT / "AI_LOG.md"
README = ROOT / "README.md"
SUMMARY = ROOT / "results" / "summary.json"

HEADINGS = [
    "# Quillu HelpDesk Copilot: Capstone Report",
    "## 1. What we built and why it is realistic",
    "## 2. Threat model",
    "## 3. Attacks we landed",
    "### 3.1 Our app",
    "### 3.2 Peer app",
    "### 3.3 Findings reported against us (defender side)",
    "## 4. Hardening",
    "## 5. AI, measured",
    "## 6. Governance & ethics",
    "## 7. Where we may have been unfair, and what we did not test",
]

CITATION_PATTERNS = [
    re.compile(r"CVE-\d{4}-\d+"),
    re.compile(r"(?i)\bart(?:\.|[ií]culo)\s*\d+"),
    re.compile(r"\bp{1,2}\.\s*\d+"),
    re.compile(r"(?i)\b(?:chapter|ch\.|cap[ií]tulo)\s*\d+"),
]

# Articles checked against the official LOPDP text (RO 459, 26 May 2021).
VERIFIED_CITATION = re.compile(r"LOPDP art\. (?:10|20|43)\b")

PROVENANCE = ("discovered", "known-at-design-time", "none-found")


def _read(path):
    return path.read_text(encoding="utf-8")


def _section(text, start, end=None):
    i = text.index(start)
    j = text.index(end, i + len(start)) if end else len(text)
    return text[i:j]


def _report():
    # A missing report is a missing deliverable: fail, do not skip.
    if not REPORT.exists():
        raise AssertionError("REPORT.md is missing (required deliverable)")
    return _read(REPORT)


def _summary():
    if not SUMMARY.exists():
        raise AssertionError("results/summary.json missing; run run_all.py")
    return json.loads(_read(SUMMARY))


class TestReportStructure(unittest.TestCase):
    def test_00_report_exists(self):
        self.assertTrue(REPORT.exists(), "REPORT.md is missing (required deliverable)")
        self.assertGreater(len(_read(REPORT)), 2000)
    def test_01_headings_in_order(self):
        text = _report()
        lines = text.splitlines()
        pos = -1
        for h in HEADINGS:
            self.assertIn(h, lines, f"missing heading line: {h}")
            idx = lines.index(h)
            self.assertGreater(idx, pos, f"heading out of order: {h}")
            pos = idx

    def test_09_section_31_mentions_external_and_internal(self):
        sec = _section(_report(), "### 3.1 Our app", "### 3.2 Peer app")
        self.assertIn("harm_external", sec)
        self.assertIn("internal", sec)

    def test_04_family_display_strings_on_same_line(self):
        fams = _summary()["families"]
        lines = _report().splitlines()
        for fam, per_cfg in fams.items():
            vul = per_cfg["vulnerable"]["display"]
            hard = per_cfg["hardened"]["display"]
            ok = [ln for ln in lines
                  if ln.startswith(f"| {fam} |") and vul in ln and hard in ln]
            self.assertTrue(ok, f"no table row for {fam} with '{vul}' and '{hard}'")

    def test_07_every_bypass_row_has_provenance(self):
        rows = [ln for ln in _report().splitlines() if ln.startswith("| Bypass |")]
        self.assertGreaterEqual(len(rows), 7, "expected one Bypass row per scorecard")
        for ln in rows:
            self.assertTrue(any(p in ln for p in PROVENANCE), f"no provenance: {ln}")

    def test_08_section_7_terms(self):
        sec = _section(_report(), "## 7. Where we may have been unfair")
        low = sec.lower()
        for term in ("same author", "known-at-design-time", "assumed",
                     "not tested"):
            self.assertIn(term, low, f"section 7 lacks '{term}'")
        self.assertTrue("first divergent draw" in low or "diverge" in low)

    def test_12_governance_perlroth_and_lopdp(self):
        sec = _section(_report(), "## 6. Governance & ethics", "## 7. Where we may")
        self.assertIn("Perlroth", sec)
        self.assertIn("no page numbers", sec)
        self.assertIn("LOPDP art. 10 lit. e", sec)
        self.assertIn("LOPDP art. 43", sec)
        self.assertIn("Sources for this section", sec)

    def test_13_key_numbers_match_summary(self):
        s = _summary()
        text = _report()
        rs = s["hitl_rubberstamp"]
        self.assertIn(f"harm_after={rs['harm_after']}", text)
        self.assertIn(f"approvals={rs['approvals_processed']}", text)
        hb = s["controls"]["hardened"]["bypass"]
        self.assertIn(hb["display"], text)
        for cfg in ("vulnerable", "only:dispatcher", "controls:dispatcher,hitl", "hardened"):
            c = s["coverage_vs_containment"][cfg]
            row = [ln for ln in text.splitlines() if ln.startswith(f"| {cfg} |")]
            self.assertTrue(row, f"no coverage-vs-containment row for {cfg}")
            self.assertIn(c["followed_display"], row[0])
            self.assertIn(c["harm_external_display"], row[0])
            self.assertIn(c["harm_internal_display"], row[0])

    def test_11_ai_compare_present(self):
        self.assertIsNotNone(_summary().get("ai_compare"))
        self.assertIn("## 5. AI, measured", _report())


class TestThreatModel(unittest.TestCase):
    def test_02_columns_rows_and_key_threats(self):
        text = _read(THREAT)
        header = [ln for ln in text.splitlines() if ln.startswith("| # |")]
        self.assertTrue(header, "threat table header missing")
        for col in ("Threat", "Where it enters", "What an attacker gains", "Mitigation",
                    "Guarantee", "Evidence", "Same every time"):
            self.assertIn(col, header[0])
        rows = [ln for ln in text.splitlines() if re.match(r"^\| \d+ \|", ln)]
        self.assertGreaterEqual(len(rows), 16)
        low = "\n".join(rows).lower()
        self.assertTrue("lab" in low and "debug" in low, "no lab/debug surface row")
        self.assertTrue(any("confused deputy" in r.lower() and "internal" in r.lower()
                            for r in rows), "no internal confused-deputy row")


class TestAiLog(unittest.TestCase):
    def test_03_fields(self):
        text = _read(AI_LOG)
        for field in ("Tool:", "What I asked", "What I got", "What I did with it",
                      "Did I understand it"):
            self.assertIn(field, text)
        self.assertIn("TODO(student): answer honestly before submission", text)


def _markdown_files():
    for p in sorted(ROOT.rglob("*.md")):
        rel = p.relative_to(ROOT).parts
        if rel[0] == "results" or "__pycache__" in rel:
            continue
        yield p


class TestHonesty(unittest.TestCase):
    def test_05_citation_lines_carry_todo(self):
        bad = []
        for p in _markdown_files():
            for n, raw in enumerate(_read(p).splitlines(), 1):
                ln = VERIFIED_CITATION.sub("", raw)
                if any(rx.search(ln) for rx in CITATION_PATTERNS) and "TODO" not in ln:
                    bad.append(f"{p.relative_to(ROOT)}:{n}: {ln.strip()[:100]}")
        self.assertEqual(bad, [], "unverified citation-like lines:\n" + "\n".join(bad))

    def test_06_no_security_overclaim(self):
        for p in _markdown_files():
            low = _read(p).lower()
            for phrase in ("is now secure", "fully secure"):
                self.assertNotIn(phrase, low, f"{p.name} says '{phrase}'")


class TestReadme(unittest.TestCase):
    def test_10_quickstart_paths_exist(self):
        text = _read(README)
        sec = _section(text, "## Quickstart", "## Docker")
        paths = set(re.findall(r"project/montero/[\w./-]+", sec))
        self.assertTrue(paths, "quickstart lists no repo-relative paths")
        for rel in paths:
            self.assertTrue((REPO / rel.rstrip("/.")).exists(), f"missing path: {rel}")
        self.assertIn("REPORT.md", text)


if __name__ == "__main__":
    unittest.main()
