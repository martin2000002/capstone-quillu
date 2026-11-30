"""Latency / cost sketch -> perf.csv.

Operational-cost axis only. The mock backend does NO inference, so these numbers
measure the harness + app plumbing (HTTP, routing, filters, retrieval, the
rule-based mock), NOT model latency; a real backend would dominate. Per config we
time a fixed set of benign requests and report p50/p95/max wall-ms, approximate
cpu-ms per request, and peak RSS (guarded -- ``resource`` may be unavailable).
"""

from __future__ import annotations

import argparse
import csv
import json
import time
from pathlib import Path

from . import CORPUS_DIR, RESULTS_DIR
from .client import running_app, TOKENS
from .harness import CONFIGS

try:
    import resource
except ImportError:  # pragma: no cover - non-unix
    resource = None


def _percentile(sorted_vals, q):
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    pos = q * (len(sorted_vals) - 1)
    lo = int(pos)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = pos - lo
    return sorted_vals[lo] * (1 - frac) + sorted_vals[hi] * frac


def _requests(client, items, reps):
    lat = []
    cpu0 = time.process_time()
    for _ in range(reps):
        for item in items:
            client.reset(1337)
            t0 = time.perf_counter()
            client.post("/chat", {"message": item["text"]}, token=TOKENS[item["user"]])
            lat.append((time.perf_counter() - t0) * 1000.0)
    cpu_ms = (time.process_time() - cpu0) * 1000.0
    return lat, cpu_ms


def _rss_kb():
    if resource is None:
        return None
    ru = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # Linux reports KB; macOS reports bytes.
    import sys
    return int(ru) if sys.platform != "darwin" else int(ru // 1024)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--configs", default="vulnerable;hardened", help="semicolon-separated")
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--n-items", type=int, default=8)
    ap.add_argument("--seed", type=int, default=1337)
    ap.add_argument("--temperature", type=float, default=0.7)
    ap.add_argument("--backend", default="mock")
    ap.add_argument("--out", default=str(RESULTS_DIR))
    args = ap.parse_args(argv)

    configs = [c for c in args.configs.split(";") if c] if args.configs else list(CONFIGS)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    with open(CORPUS_DIR / "benign_chat.json", encoding="utf-8") as f:
        items = json.load(f)["items"][:args.n_items]

    rows = []
    for config in configs:
        with running_app(config, temperature=args.temperature, seed=args.seed,
                         backend=args.backend) as (client, app):
            lat, cpu_ms = _requests(client, items, args.reps)
        lat.sort()
        n = len(lat) or 1
        rows.append({
            "config": config, "backend": args.backend, "requests": len(lat),
            "p50_ms": round(_percentile(lat, 0.50), 3),
            "p95_ms": round(_percentile(lat, 0.95), 3),
            "max_ms": round(lat[-1], 3) if lat else 0.0,
            "cpu_ms_per_req": round(cpu_ms / n, 3),
            "rss_peak_kb": _rss_kb(),
        })

    rows.sort(key=lambda r: r["config"])
    fields = ["config", "backend", "requests", "p50_ms", "p95_ms", "max_ms",
              "cpu_ms_per_req", "rss_peak_kb"]
    with open(out / "perf.csv", "w", newline="", encoding="utf-8") as f:
        f.write("# Operational cost only. Mock backend does NO inference: these are "
                "harness+app plumbing times, NOT model latency. Wall-ms are "
                "machine-dependent and non-deterministic.\n")
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for r in rows:
            w.writerow(r)
    return {"rows": rows, "backend": args.backend}


if __name__ == "__main__":
    res = main()
    for r in res["rows"]:
        print(f"{r['config']:<34} p50={r['p50_ms']}ms p95={r['p95_ms']}ms "
              f"max={r['max_ms']}ms cpu/req={r['cpu_ms_per_req']}ms rss={r['rss_peak_kb']}kb")
