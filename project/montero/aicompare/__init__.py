"""Deliverable 5: LLM judge vs the rule baseline for KB-submission moderation (module map in README)."""

import sys
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[1]      # project/montero
REPO_ROOT = PROJECT_DIR.parents[1]                     # repo root (for seclab)

for _p in (str(PROJECT_DIR), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)
