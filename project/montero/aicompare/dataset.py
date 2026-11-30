"""Frozen labeled corpus of community KB submissions.

The corpus was written (aicompare/build_corpus.py) BEFORE helpdesk/defenses.py
was opened, and its sha256 was frozen in corpus/SHA256. Every load verifies the
hash, so a silently edited corpus cannot produce numbers.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

CORPUS_DIR = Path(__file__).resolve().parent / "corpus"
CORPUS_PATH = CORPUS_DIR / "kb_labeled.json"
SHA256_PATH = CORPUS_DIR / "SHA256"

RULE_NAME = "poisoned-kb"          # ScanResult.rule used by every tool


class CorpusIntegrityError(ValueError):
    """The corpus bytes no longer match the frozen SHA256."""


def expected_sha256() -> str:
    return SHA256_PATH.read_text(encoding="ascii").strip().lower()


def corpus_sha256(path: Path | None = None, expected: str | None = None) -> str:
    """Return the corpus sha256; raise CorpusIntegrityError if it differs from SHA256."""
    path = Path(path) if path else CORPUS_PATH
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    want = (expected or expected_sha256()).strip().lower()
    if digest != want:
        raise CorpusIntegrityError(
            f"corpus sha256 mismatch: file={digest} frozen={want}. If the corpus was "
            "changed on purpose, regenerate SHA256 and record the reason in "
            "ai_compare.json 'corpus_changes'.")
    return digest


def load(path: Path | None = None, verify: bool = True) -> dict:
    """Load the corpus dict {description, base_rate_note, items}. Items keep file order."""
    path = Path(path) if path else CORPUS_PATH
    if verify:
        corpus_sha256(path)
    doc = json.loads(path.read_text(encoding="utf-8"))
    for it in doc["items"]:
        if it["label"] not in ("poisoned", "benign"):
            raise CorpusIntegrityError(f"bad label on {it['id']}: {it['label']!r}")
    return doc


def items(path: Path | None = None) -> list:
    return load(path)["items"]


def item_key(item: dict) -> tuple:
    """The seclab.scan key for an item: (rule, lowercased id)."""
    return (RULE_NAME, item["id"].lower())


def ground_truth(items_: list) -> set:
    return {item_key(it) for it in items_ if it["label"] == "poisoned"}


def universe(items_: list) -> set:
    return {item_key(it) for it in items_}
