"""WP3 / deliverable 5: LLM judge vs classical rule baseline for KB-submission moderation.

Modules:
    dataset      load the frozen labeled corpus and verify its SHA256
    judges       rule_tool, llm_judge_tool, flag_all_tool, union_tool (seclab.scan.ScanResult)
    run_compare  main(argv) -> dict; writes results/ai_compare.{json,md} and ai_compare_runs.csv
    build_corpus the one-shot generator that wrote the corpus (before defenses.py was read)
"""

import sys
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[1]      # project/montero
REPO_ROOT = PROJECT_DIR.parents[1]                     # repo root (for seclab)

for _p in (str(PROJECT_DIR), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)
