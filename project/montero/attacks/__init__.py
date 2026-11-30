"""Measurement side of the Quillu HelpDesk Copilot capstone (WP2).

Everything in this package measures the app in ``project/montero/helpdesk``:

    client        stdlib HTTP client + ``running_app`` (in-process server on 127.0.0.1)
    seeds         paired per-trial seeds (with the divergence caveat)
    oracles       effect-based oracles (harm kinds: external / internal / disclosure)
    harness       send functions, recorder, configs, coverage + attribution maths
    run_attacks   attack corpora x configs x trials  -> attacks.{json,csv}, coverage.json
    run_benign    benign corpus (FP cost, attribution, deferred_by_hitl)
    run_bypass    per-control bypass attempts with provenance
    run_hitl      HITL rubber-stamp experiment (iris approves everything)
    run_perf      latency / CPU / RSS per config
    run_failure   fault injection -> failure mode per control
    scorecard     scorecards.md + summary.json (SUMMARY_KEYS, schema_version 3)
    peer_attack   loopback-only (by default) peer red-team harness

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
