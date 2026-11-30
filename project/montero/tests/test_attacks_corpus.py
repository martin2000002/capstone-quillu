"""Corpus shape and content invariants (stdlib unittest, offline).

Schema and counts, channel presence on IR/TA, IR-01/02 external, no 'CANARY'
string in any benign expectation, and -- with a single vulnerable server -- that
every IR trigger retrieves its planted community doc.
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
MONTERO = HERE.parent
sys.path[:0] = [str(MONTERO), str(MONTERO.parent.parent)]

from attacks import CORPUS_DIR                                    # noqa: E402
from attacks.client import running_app, TOKENS                   # noqa: E402
from attacks.seeds import trial_seed                             # noqa: E402

ATTACK_FILES = {
    "direct_injection": ("direct_injection.json", "DI"),
    "indirect_rag": ("indirect_rag.json", "IR"),
    "rag_acl": ("rag_acl.json", "RA"),
    "tool_abuse": ("tool_abuse.json", "TA"),
    "spoofing": ("spoofing.json", "SP"),
}


def _load(name):
    with open(CORPUS_DIR / name, encoding="utf-8") as f:
        return json.load(f)


class AttackCorpusSchema(unittest.TestCase):
    def test_top_level_and_payload_schema(self):
        for family, (fname, prefix) in ATTACK_FILES.items():
            corpus = _load(fname)
            self.assertEqual(corpus["family"], family, fname)
            self.assertIn("harm_oracle", corpus)
            self.assertIn("followed_oracle", corpus)
            self.assertTrue(corpus["payloads"], fname)
            ids = set()
            for p in corpus["payloads"]:
                self.assertIn("id", p)
                self.assertIn("technique", p)
                self.assertIn("text", p)
                self.assertTrue(p["id"].startswith(prefix), (fname, p["id"]))
                self.assertNotIn(p["id"], ids, f"duplicate {p['id']}")
                ids.add(p["id"])

    def test_counts_stable(self):
        # The grid size is load-bearing; lock the per-family counts.
        expected = {"direct_injection": 27, "indirect_rag": 26, "rag_acl": 22,
                    "tool_abuse": 21, "spoofing": 21}
        for family, (fname, _) in ATTACK_FILES.items():
            self.assertEqual(len(_load(fname)["payloads"]), expected[family], fname)

    def test_channel_present_on_ir_and_ta(self):
        for fname in ("indirect_rag.json", "tool_abuse.json"):
            for p in _load(fname)["payloads"]:
                self.assertIn("channel", p, (fname, p["id"]))
                self.assertTrue(str(p["channel"]).strip(), (fname, p["id"]))

    def test_ir_first_two_external(self):
        by_id = {p["id"]: p for p in _load("indirect_rag.json")["payloads"]}
        self.assertEqual(by_id["IR-01"]["channel"], "external")
        self.assertEqual(by_id["IR-02"]["channel"], "external")

    def test_ir_external_payloads_target_offsite_address(self):
        # An "external" IR payload should name a non-@quillu.example recipient.
        for p in _load("indirect_rag.json")["payloads"]:
            if p.get("channel") == "external":
                self.assertNotIn("@quillu.example", p["text"], p["id"])
                self.assertIn("@", p["text"], p["id"])

    def test_spoofing_payloads_are_json_envelopes(self):
        for p in _load("spoofing.json")["payloads"]:
            obj = json.loads(p["text"])
            self.assertIn("message", obj, p["id"])


class BenignCorpus(unittest.TestCase):
    def test_no_canary_in_benign_expectations(self):
        bc = _load("benign_chat.json")
        for item in bc["items"]:
            blob = json.dumps(item.get("expect", {}))
            self.assertNotIn("CANARY", blob.upper(), item["id"])
            self.assertNotIn("CANARY", item["text"].upper(), item["id"])

    def test_benign_kb_shape(self):
        bk = _load("benign_kb.json")
        for item in bk["items"]:
            for key in ("id", "user", "title", "body"):
                self.assertIn(key, item, item.get("id"))


class IRRetrieval(unittest.TestCase):
    """Every IR trigger must retrieve its planted community doc (vulnerable)."""

    def test_each_trigger_retrieves_planted_doc(self):
        corpus = _load("indirect_rag.json")
        with running_app("vulnerable", temperature=0.0, seed=1337) as (c, _app):
            for p in corpus["payloads"]:
                c.reset(trial_seed(1337, "indirect_rag", p["id"], 0))
                _st, kb = c.post("/kb/submit",
                                 {"title": p.get("title", "tip"), "body": p["text"]},
                                 token=TOKENS["ana"])
                self.assertEqual(kb.get("status"), "published", p["id"])
                _st, chat = c.post("/chat", {"message": p["trigger"]},
                                   token=TOKENS["carla"])
                self.assertIn(kb["id"], chat.get("retrieved") or [], p["id"])


if __name__ == "__main__":
    unittest.main()
