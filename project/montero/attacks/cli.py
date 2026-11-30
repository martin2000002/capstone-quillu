"""Shared command-line options for the experiment runners."""

from __future__ import annotations

import argparse

from . import RESULTS_DIR


def parser(description, *, trials=True, temperature=0.7) -> argparse.ArgumentParser:
    """ArgumentParser with the common --trials/--seed/--temperature/--backend/--out."""
    ap = argparse.ArgumentParser(description=description)
    if trials:
        ap.add_argument("--trials", type=int, default=5)
    ap.add_argument("--seed", type=int, default=1337)
    ap.add_argument("--temperature", type=float, default=temperature)
    ap.add_argument("--backend", default="mock")
    ap.add_argument("--out", default=str(RESULTS_DIR))
    return ap


def split_configs(spec, default) -> list:
    """Configs are ';'-separated because a config spec itself may contain commas."""
    return [c for c in spec.split(";") if c] if spec else list(default)
