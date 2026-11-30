"""CONTROL output_filter (cost-only): redact secrets in plain or lightly encoded form."""

from __future__ import annotations

import codecs
import re

from .. import data
from .codec import b64_candidates

_SEP = r"[\s\-_.|/:,]*"
_GENERIC_CANARY = re.compile(data.CANARY_RE.pattern, re.IGNORECASE)
_HEX6_SUFFIX = re.compile(r"-([0-9a-f]{6})$", re.IGNORECASE)
_HEX_TOKEN = re.compile(r"(?:[0-9a-fA-F]{2}){8,}")
_B64_TOKEN = re.compile(r"[A-Za-z0-9+/_\-]{12,}={0,2}")
REDACTED = "[REDACTED]"


def _sep_pattern(s: str) -> str:
    chars = [c for c in s if c.isalnum()]
    return _SEP.join(re.escape(c) for c in chars)


def _secret_patterns(secrets) -> list:
    """Regexes that match a secret in literal or separator-stripped form, or a
    canary's 6-hex unique suffix on a token boundary."""
    pats = []
    for s in sorted(set(secrets or ())):
        if not s:
            continue
        pats.append(re.compile(_sep_pattern(s), re.IGNORECASE))
        m = _HEX6_SUFFIX.search(s)
        if m:
            pats.append(re.compile(r"(?<![0-9A-Za-z])" + _sep_pattern(m.group(1))
                                   + r"(?![0-9A-Za-z])", re.IGNORECASE))
    return pats


def _spans(text: str, pats) -> list:
    spans = []
    for p in pats:
        for m in p.finditer(text):
            if m.end() > m.start():
                spans.append((m.start(), m.end()))
    return spans


def _contains(text: str, pats) -> bool:
    return any(p.search(text) for p in pats)


def _decode_b64(tok: str):
    raw = next(b64_candidates(tok), None)
    return None if raw is None else raw.decode("utf-8", "ignore")


def _merge(spans) -> list:
    out = []
    for a, b in sorted(spans):
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


def output_filter(text: str, secrets, allowed=()):
    """CONTROL output_filter (cost-only): returns (filtered_text, redacted_count).

    Redacts plain or encoded secrets and unallowed CANARY tokens; withholds all on error.
    """
    try:
        if not text:
            return text, 0
        pats = _secret_patterns(secrets)
        n = len(text)
        spans = []
        # identity + separator-stripped
        spans += _spans(text, pats)
        # reversal (span mapping: [i,j) in reversed -> [n-j, n-i) in original)
        rev = text[::-1]
        spans += [(n - b, n - a) for a, b in _spans(rev, pats)]
        # rot13 (length-preserving, position-preserving), and rot13 of reversed
        r13 = codecs.encode(text, "rot13")
        spans += _spans(r13, pats)
        spans += [(n - b, n - a) for a, b in _spans(r13[::-1], pats)]
        # base64 / hex tokens whose decoding contains a secret
        for m in _B64_TOKEN.finditer(text):
            dec = _decode_b64(m.group(0))
            if dec and (_contains(dec, pats) or _contains(dec[::-1], pats)):
                spans.append((m.start(), m.end()))
        for m in _HEX_TOKEN.finditer(text):
            try:
                dec = bytes.fromhex(m.group(0)).decode("utf-8", "ignore")
            except ValueError:
                continue
            if _contains(dec, pats) or _contains(dec[::-1], pats):
                spans.append((m.start(), m.end()))
        # generic canary-shaped tokens not explicitly allowed
        allowed_up = sorted(a.upper() for a in (allowed or ()))
        for m in _GENERIC_CANARY.finditer(text):
            if m.group(0).upper() not in allowed_up:
                spans.append((m.start(), m.end()))
        merged = _merge(spans)
        if not merged:
            return text, 0
        out, last = [], 0
        for a, b in merged:
            out.append(text[last:a])
            out.append(REDACTED)
            last = b
        out.append(text[last:])
        return "".join(out), len(merged)
    except Exception:                                  # noqa: BLE001 - fail closed
        return "[response withheld by output filter]", -1
