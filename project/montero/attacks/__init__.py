"""Measurement side of the capstone: oracles, harness and experiment runners (module map in README).

Importing this package puts ``project/montero`` (for ``helpdesk``) and the repo
root (for ``seclab``) on ``sys.path``.
"""

from __future__ import annotations

import sys
from pathlib import Path

ATTACKS_DIR = Path(__file__).resolve().parent
PROJECT_DIR = ATTACKS_DIR.parent
REPO_ROOT = PROJECT_DIR.parents[1]
CORPUS_DIR = ATTACKS_DIR / "corpus"
RESULTS_DIR = PROJECT_DIR / "results"

for _p in (str(PROJECT_DIR), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)
