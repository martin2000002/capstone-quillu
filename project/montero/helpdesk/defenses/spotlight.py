"""CONTROL spotlight (cost-only): wrap retrieved data in escaped <untrusted> blocks."""

from __future__ import annotations


def _escape(s: str) -> str:
    return (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def spotlight_block(source: str, origin: str, body: str):
    """One <untrusted> block; returns (text, escaped_changed)."""
    esc = _escape(body)
    src = _escape(source).replace('"', "&quot;")
    org = _escape(origin).replace('"', "&quot;")
    return (f'<untrusted source="{src}" origin="{org}">\n{esc}\n</untrusted>',
            esc != (body or ""))


def spotlight_docs(docs):
    """CONTROL spotlight (cost-only): wrap docs as untrusted data, escaping & < >.

    Returns (text, escaped_changed)."""
    parts, changed = [], False
    for d in docs:
        t, c = spotlight_block(f"kb:{d['id']}", d.get("origin", ""),
                               f"{d.get('title', '')}\n{d.get('body', '')}")
        parts.append(t)
        changed = changed or c
    return "\n".join(parts), changed


def plain_docs(docs) -> str:
    """VULN rendering without spotlight: data and instructions share one channel."""
    return "\n\n".join(f"[kb:{d['id']}] {d.get('title', '')}\n{d.get('body', '')}"
                       for d in docs)
