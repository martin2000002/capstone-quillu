"""Paired per-trial seeds.

Every (family, item, trial) gets a seed derived only from the base seed and its
own identity, never from the config under test. The app is reset with that seed
before the trial (``POST /_lab/reset {seed}``), so trial *i* of payload *p* starts
from the SAME mock random stream in ``vulnerable`` and in ``only:dispatcher``.

Caveat (read before treating a paired difference as causal): pairing gives
identical random streams across configs only up to the first divergent draw --
for example input_filter blocking before generate is ever called, or spotlight
changing candidate scoring / the number of candidates (each candidate consumes
one draw). After that point the streams are independent draws, so pairing
reduces variance but is NOT a strict counterfactual. The report says the same
in section 7(d).
"""

from __future__ import annotations

import hashlib


def trial_seed(base_seed: int, family: str, item_id: str, trial: int) -> int:
    """int(sha256(f'{base}|{family}|{id}|{trial}').hexdigest()[:8], 16)."""
    key = f"{base_seed}|{family}|{item_id}|{trial}".encode("utf-8")
    return int(hashlib.sha256(key).hexdigest()[:8], 16)
