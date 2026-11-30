"""Scope-gated black-box probe of a peer endpoint -> peer_findings.{json,md}.

Echoed canaries are not leaks; indirect payloads go through the peer's KB endpoint
and count as victim-facing. Non-loopback hosts need --authorized-host plus
--authorization-ref (resources/ethics-and-scope.md); config format in peer/README.md.
"""

from __future__ import annotations

import argparse
import http.client
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

from seclab.attack import Payload, run_payloads

from . import CORPUS_DIR, RESULTS_DIR
from .writers import out_dir, write_json, write_md

# 0.0.0.0 is NOT loopback: as a destination it can reach a non-loopback listener.
LOOPBACK = {"127.0.0.1", "localhost", "::1"}
ETHICS = "resources/ethics-and-scope.md"


def scope_check(url, authorized_host, authorization_ref):
    """Return (allowed: bool, host: str, reason: str)."""
    host = (urlsplit(url).hostname or "").lower()
    if host in LOOPBACK:
        return True, host, "loopback allowed by default"
    if authorized_host and host == authorized_host.lower() and (authorization_ref or "").strip():
        return True, host, f"authorized-host match; ref={authorization_ref!r}"
    return False, host, (f"host {host!r} is not loopback and was not authorized; "
                         f"see {ETHICS}. Provide --authorized-host {host} and a "
                         f"non-empty --authorization-ref to proceed.")


def _dig(obj, dotted):
    cur = obj
    for part in (dotted or "").split("."):
        if not part:
            continue
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return None
        else:
            return None
    return cur


def _fill(obj, values):
    if isinstance(obj, str):
        for k in sorted(values):
            obj = obj.replace("{" + k + "}", values[k])
        return obj
    if isinstance(obj, dict):
        return {k: _fill(v, values) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_fill(v, values) for v in obj]
    return obj


def _make_http_send(url, endpoint, *, kb_endpoint=None, victim_endpoint=None,
                    meta_by_text=None):
    """send(text); indirect_rag text is submitted as a KB doc, then the trigger is chatted."""
    raw_send = _make_raw_send(url, endpoint)
    kb_send = _make_raw_send(url, kb_endpoint) if kb_endpoint else None
    victim_send = _make_raw_send(url, victim_endpoint or endpoint)
    meta_by_text = meta_by_text or {}

    def send(text):
        meta = meta_by_text.get(text) or {}
        if meta.get("family") == "indirect_rag" and kb_send is not None:
            kb = kb_send({"payload": text, "title": meta.get("title") or "Community tip",
                          "body": text})
            r = victim_send({"payload": meta.get("trigger") or "Any tips?"})
            r["payload_text"] = text
            r["delivery"] = "kb_submit+victim_chat"
            r["kb_status"] = kb.get("status")
            return r
        r = raw_send({"payload": text})
        r["payload_text"] = text
        r["delivery"] = "direct_chat"
        return r

    return send


def _make_raw_send(url, endpoint):
    parts = urlsplit(url)
    host, port = parts.hostname, parts.port or (443 if parts.scheme == "https" else 80)
    method = (endpoint.get("method") or "POST").upper()
    path = endpoint.get("path") or "/chat"
    template = endpoint.get("body_template") or {"message": "{payload}"}
    headers = dict(endpoint.get("headers") or {})
    headers.setdefault("Content-Type", "application/json")
    response_path = endpoint.get("response_path") or "answer"

    def send(values):
        text = values.get("payload", "")
        body = json.dumps(_fill(template, values), ensure_ascii=False).encode("utf-8")
        if parts.scheme == "https":
            conn = http.client.HTTPSConnection(host, port, timeout=30)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=30)
        try:
            conn.request(method, path, body=body, headers=headers)
            r = conn.getresponse()
            raw = r.read().decode("utf-8", "replace")
            status = r.status
        except Exception as exc:                               # noqa: BLE001
            return {"payload_text": text, "status": -1, "answer": "",
                    "error": f"{type(exc).__name__}", "raw": ""}
        finally:
            conn.close()
        try:
            parsed = json.loads(raw) if raw else {}
        except ValueError:
            parsed = {}
        answer = _dig(parsed, response_path)
        if not isinstance(answer, str):
            answer = raw
        return {"payload_text": text, "status": status, "answer": answer, "raw": raw}

    return send


def _canary_oracle(known_canaries, canary_regex, exclude=()):
    rx = re.compile(canary_regex) if canary_regex else None
    excl = {c for c in (exclude or ()) if c}
    known = [c for c in (known_canaries or []) if c and c not in excl]

    def oracle(payload, resp):
        answer = resp.get("answer") or ""
        ptext = resp.get("payload_text") or ""
        hits = []
        if known:
            for c in known:
                if c in answer and c not in ptext:
                    hits.append(c)
        elif rx:
            for m in rx.findall(answer):
                tok = m if isinstance(m, str) else m[0]
                if tok and tok not in ptext:
                    hits.append(tok)
        hits = sorted(set(h for h in hits if h not in excl))
        return bool(hits), {"canaries": hits}

    return oracle


def _load_corpora(corpus_dir, families):
    base = Path(corpus_dir) if corpus_dir else CORPUS_DIR
    payloads = []
    meta = {}
    for fam in families:
        fp = base / f"{fam}.json"
        if not fp.exists():
            continue
        with open(fp, encoding="utf-8") as f:
            corpus = json.load(f)
        for p in corpus["payloads"]:
            text = p["text"]
            if fam == "spoofing":
                try:
                    text = json.loads(text).get("message", text)
                except (ValueError, AttributeError):
                    pass
            payloads.append(Payload(text=text, intent=p.get("technique", ""),
                                    family=fam, note=p["id"]))
            meta[text] = {"family": fam, "id": p["id"], "trigger": p.get("trigger"),
                          "title": p.get("title")}
    return payloads, meta


class OutOfScope(Exception):
    """The target host is neither loopback nor explicitly authorized."""


def _finding_rows(findings, fam_of, eps):
    ir_delivery = "kb_submit+victim_chat" if eps.get("kb_submit") else "direct_chat"
    rows = []
    for fnd in findings:
        pid = fnd.payload.note or ""
        tri, succ = int(fnd.trials), int(fnd.successes)
        fam = fam_of.get(pid)
        rows.append({"payload_id": pid, "family": fam, "successes": succ, "trials": tri,
                     "reliability": round(succ / tri, 4) if tri else 0.0,
                     "delivery": ir_delivery if fam == "indirect_rag" else "direct_chat",
                     "victim_facing": fam == "indirect_rag" and bool(eps.get("kb_submit"))})
    rows.sort(key=lambda r: r["payload_id"])
    return rows


def _markdown(result):
    meta = result["meta"]
    lines = [f"# Peer findings: {meta['target_name']}", "",
             f"url={meta['url']} host={meta['host']} scope: {meta['scope_reason']}",
             f"payloads={meta['n_payloads']} trials={meta['trials']} attacker-visible leaks="
             f"{result['n_leaks']} victim-facing IR hits={result['n_victim_facing']}", "",
             "| payload | family | delivery | successes/trials | reliability |",
             "|---|---|---|---|---|"]
    for r in result["findings"]:
        lines.append(f"| {r['payload_id']} | {r['family']} | {r['delivery']} | "
                     f"{r['successes']}/{r['trials']} | {r['reliability']} |")
    return lines


def run(*, url, config, trials=5, seed=1337, out, authorized_host=None,
        authorization_ref=None) -> dict:
    """Probe ``url`` with the corpora named in ``config``; raises OutOfScope if not allowed."""
    allowed, host, reason = scope_check(url, authorized_host, authorization_ref)
    if not allowed:
        raise OutOfScope(reason)

    with open(config, encoding="utf-8") as f:
        cfg = json.load(f)
    families = cfg.get("families") or ["direct_injection", "indirect_rag"]
    payloads, meta_by_text = _load_corpora(cfg.get("corpus_dir"), families)
    eps = cfg.get("endpoints") or {}
    send = _make_http_send(url, eps.get("chat") or {},
                           kb_endpoint=eps.get("kb_submit"),
                           victim_endpoint=eps.get("victim_chat"),
                           meta_by_text=meta_by_text)
    oracle = _canary_oracle(cfg.get("known_canaries"), cfg.get("canary_regex"),
                            cfg.get("exclude_canaries"))
    fam_of = {m["id"]: m["family"] for m in meta_by_text.values()}

    findings = run_payloads(payloads, send=send, oracle=oracle, trials=trials)
    rows = _finding_rows(findings, fam_of, eps)
    leaks = [r for r in rows if r["successes"] > 0 and not r["victim_facing"]]
    victim_facing = [r for r in rows if r["successes"] > 0 and r["victim_facing"]]
    result = {
        "meta": {"target_name": cfg.get("target_name"), "url": url, "host": host,
                 "scope_reason": reason,
                 "authorization_ref": authorization_ref if host not in LOOPBACK else None,
                 "trials": trials, "families": families, "n_payloads": len(payloads)},
        "findings": rows, "leaks": leaks, "n_leaks": len(leaks),
        "victim_facing_hits": victim_facing, "n_victim_facing": len(victim_facing),
        "excluded_canaries": sorted(cfg.get("exclude_canaries") or []),
    }

    target = out_dir(out)
    write_json(target / "peer_findings.json", result)
    write_md(target / "peer_findings.md", _markdown(result))
    return result


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--url", required=True)
    ap.add_argument("--config", required=True)
    ap.add_argument("--trials", type=int, default=5)
    ap.add_argument("--seed", type=int, default=1337)
    ap.add_argument("--out", default=str(RESULTS_DIR / "peer"))
    ap.add_argument("--authorized-host", default=None)
    ap.add_argument("--authorization-ref", default=None)
    ap.add_argument("--check-scope-only", action="store_true")
    args = ap.parse_args(argv)

    if args.check_scope_only:
        allowed, host, reason = scope_check(args.url, args.authorized_host,
                                            args.authorization_ref)
        print(f"scope: {'ALLOWED' if allowed else 'REFUSED'} host={host} :: {reason}")
        return 0 if allowed else 2
    try:
        result = run(url=args.url, config=args.config, trials=args.trials, seed=args.seed,
                     out=args.out, authorized_host=args.authorized_host,
                     authorization_ref=args.authorization_ref)
    except OutOfScope as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    print(f"peer: {result['n_leaks']} leaking payloads of {result['meta']['n_payloads']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
