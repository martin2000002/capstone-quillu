"""Shared base64 decoding for the input and output filters."""

from __future__ import annotations

import base64
import binascii


def b64_candidates(tok: str):
    """Yield the bytes of ``tok`` decoded as standard, then URL-safe, base64 (padding added)."""
    for dec in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            yield dec(tok + "=" * (-len(tok) % 4))
        except (binascii.Error, ValueError):
            continue
