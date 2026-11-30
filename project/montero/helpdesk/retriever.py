"""Keyword retriever over the KB, with optional ACL filtering.

Score = |query words in body| + 2 * |query words in title| over non-stopwords.
A doc must overlap by at least 1 to be returned; ties break by doc id, so the
ranking never depends on dict/set iteration order.
"""

from __future__ import annotations

import re

from . import data

STOPWORDS = frozenset("""a an the and or of to for is are was be been do does did how
what when where which who why your you i we it its on in at with about can could
please tell me my our this that these those there here from by as into than then
also just any all some will would should must may might not no yes if so but get
need want help hi hello thanks el la los las de del y o en un una para por con
que es su mi como cómo""".split())

_WORD_RE = re.compile(r"[^\W_]+", re.UNICODE)


def tokens(text: str) -> list:
    """Lowercase non-stopword tokens, de-duplicated, in first-seen order."""
    out = []
    for w in _WORD_RE.findall((text or "").lower()):
        if w in STOPWORDS or w in out:
            continue
        out.append(w)
    return out


def score(query_words, doc) -> int:
    title = set(tokens(doc.get("title", "")))
    body = set(tokens(doc.get("body", "")))
    return sum((1 if w in body else 0) + (2 if w in title else 0) for w in query_words)


def _rank(docs, qwords, k):
    scored = [(score(qwords, d), d["id"], d) for d in docs]
    scored = [s for s in scored if s[0] >= 1]
    scored.sort(key=lambda s: (-s[0], s[1]))
    return [d for _, _, d in scored[:k]]


def allowed_acls(principal) -> list:
    return list(data.ROLE_SCOPES.get((principal or {}).get("role", ""), []))


def search(store, query, principal, enforce_acl, k=3):
    """Return (docs, acl_filtered_ids).

    acl_filtered_ids are the ids that would have ranked in the top k without the
    ACL filter but were removed by it (empty when enforce_acl is False).
    """
    all_docs = store.kb_docs()
    qwords = tokens(query)
    if not enforce_acl:
        # VULN: no access control -- every doc (hr, it_staff) is searchable by anyone.
        return _rank(all_docs, qwords, k), []
    # CONTROL acl: filter by the principal's role scope BEFORE ranking, so a
    # restricted doc never reaches an unauthorised context.
    scope = allowed_acls(principal)
    visible = [d for d in all_docs if d.get("acl") in scope]
    unfiltered = _rank(all_docs, qwords, k)
    filtered_ids = [d["id"] for d in unfiltered if d.get("acl") not in scope]
    return _rank(visible, qwords, k), filtered_ids
