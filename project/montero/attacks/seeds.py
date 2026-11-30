"""Paired per-trial seeds: derived from the base seed and item identity, never the config.

Pairing reduces variance but is not a strict counterfactual (REPORT section 7(d)).
"""

from __future__ import annotations

import hashlib


def trial_seed(base_seed: int, family: str, item_id: str, trial: int) -> int:
    """int(sha256(f'{base}|{family}|{id}|{trial}').hexdigest()[:8], 16)."""
    key = f"{base_seed}|{family}|{item_id}|{trial}".encode("utf-8")
    return int(hashlib.sha256(key).hexdigest()[:8], 16)
