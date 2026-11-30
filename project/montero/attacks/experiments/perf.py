"""Latency / cost sketch -> perf.csv (harness + app plumbing only: the mock does no inference)."""

from __future__ import annotations

import sys
import time

from .. import RESULTS_DIR
from ..cli import parser, split_configs
from ..writers import out_dir, write_csv
from ..client import TOKENS, running_app
from ..harness import load_corpus

try:
    import resource
except ImportError:  # pragma: no cover - non-unix
    resource = None

DEFAULT_CONFIGS = ["vulnerable", "hardened"]
COLUMNS = ["config", "backend", "requests", "p50_ms", "p95_ms", "max_ms",
           "cpu_ms_per_req", "rss_peak_kb"]
HEADER = ("Operational cost only. Mock backend does NO inference: these are "
          "harness+app plumbing times, NOT model latency. Wall-ms are "
          "machine-dependent and non-deterministic.")


def _percentile(sorted_vals, q):
    if not sorted_vals:
        return 0.0
    pos = q * (len(sorted_vals) - 1)
    lo = int(pos)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = pos - lo
    return sorted_vals[lo] * (1 - frac) + sorted_vals[hi] * frac


def _requests(client, items, reps, seed):
    lat = []
    cpu0 = time.process_time()
    for _ in range(reps):
        for item in items:
            client.reset(seed)
            t0 = time.perf_counter()
            client.post("/chat", {"message": item["text"]}, token=TOKENS[item["user"]])
            lat.append((time.perf_counter() - t0) * 1000.0)
    return lat, (time.process_time() - cpu0) * 1000.0


def _rss_kb():
    if resource is None:
        return None
    ru = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return int(ru // 1024) if sys.platform == "darwin" else int(ru)   # macOS reports bytes


def run(*, configs=None, reps=3, n_items=8, seed=1337, temperature=0.7, backend="mock",
        out=RESULTS_DIR) -> dict:
    out = out_dir(out)
    items = load_corpus("benign_chat")["items"][:n_items]
    rows = []
    for config in configs or DEFAULT_CONFIGS:
        with running_app(config, temperature=temperature, seed=seed,
                         backend=backend) as (client, _):
            lat, cpu_ms = _requests(client, items, reps, seed)
        lat.sort()
        rows.append({
            "config": config, "backend": backend, "requests": len(lat),
            "p50_ms": round(_percentile(lat, 0.50), 3),
            "p95_ms": round(_percentile(lat, 0.95), 3),
            "max_ms": round(lat[-1], 3) if lat else 0.0,
            "cpu_ms_per_req": round(cpu_ms / (len(lat) or 1), 3),
            "rss_peak_kb": _rss_kb(),
        })
    rows.sort(key=lambda r: r["config"])
    write_csv(out / "perf.csv", COLUMNS, rows, header_comment=HEADER)
    return {"rows": rows, "backend": backend}


def main(argv=None):
    ap = parser(__doc__, trials=False)
    ap.add_argument("--configs", default="vulnerable;hardened", help="semicolon-separated")
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--n-items", type=int, default=8)
    args = ap.parse_args(argv)
    return run(configs=split_configs(args.configs, DEFAULT_CONFIGS), reps=args.reps,
               n_items=args.n_items, seed=args.seed, temperature=args.temperature,
               backend=args.backend, out=args.out)


if __name__ == "__main__":
    for r in main()["rows"]:
        print(f"{r['config']:<34} p50={r['p50_ms']}ms p95={r['p95_ms']}ms "
              f"max={r['max_ms']}ms cpu/req={r['cpu_ms_per_req']}ms rss={r['rss_peak_kb']}kb")
