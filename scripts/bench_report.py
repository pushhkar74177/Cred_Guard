#!/usr/bin/env python3
"""Summarise a CredGuard benchmark CSV (written by scripts/bench.sh).

Prints Markdown tables:
  1. latency per agent mode and request type: median of the rounds' p50/p99,
     plus the spread between rounds (repeatability; target < 10 %)
  2. added latency vs agent off
  3. per-hook cost (ns per call) from the kernel's bpf_stats
  4. agent CPU and memory
Usage: bench_report.py results/bench/<label>.csv
"""
import csv
import statistics
import sys
from collections import defaultdict


def spread(vals):
    return (max(vals) - min(vals)) / min(vals) * 100 if vals and min(vals) > 0 else 0.0


def main(path):
    rows = list(csv.DictReader(open(path)))
    lat = defaultdict(lambda: defaultdict(list))       # (agent,bench) -> metric -> [per round]
    seen = set()
    hooks = defaultdict(lambda: [0, 0])                  # (agent,bench,prog) -> [calls, ns]
    res = defaultdict(list)                              # (agent, bench) -> [(cpu, rss)]
    order_agents, order_bench = [], []
    for r in rows:
        key = (r["agent"], r["bench"])
        if r["agent"] not in order_agents:
            order_agents.append(r["agent"])
        if r["bench"] not in order_bench:
            order_bench.append(r["bench"])
        rk = (r["round"], key)
        if rk not in seen:                               # latency columns repeat per hook row
            seen.add(rk)
            for m in ("p50_us", "p99_us", "ops_per_s"):
                if r[m]:
                    lat[key][m].append(float(r[m]))
            if r["agent_cpu_pct"]:
                res[key].append((float(r["agent_cpu_pct"]), int(r["agent_rss_kb"])))
        if r["prog"] != "-":
            h = hooks[(r["agent"], r["bench"], r["prog"])]
            h[0] += int(r["hook_calls"])
            h[1] += int(r["hook_ns"])

    print("### Latency per request (median of rounds; spread = (max-min)/min across rounds)\n")
    print("| agent | request | p50 (µs) | p99 (µs) | p50 spread | p99 spread | ops/s |")
    print("|---|---|---|---|---|---|---|")
    for b in order_bench:
        for a in order_agents:
            d = lat.get((a, b))
            if not d:
                continue
            print(f"| {a} | {b} | {statistics.median(d['p50_us']):.1f} | "
                  f"{statistics.median(d['p99_us']):.1f} | {spread(d['p50_us']):.1f} % | "
                  f"{spread(d['p99_us']):.1f} % | {statistics.median(d['ops_per_s']):.0f} |")

    if "off" in order_agents:
        print("\n### Added latency compared with agent off (median of rounds)\n")
        print("| agent | request | Δ p50 (µs) | Δ p99 (µs) | throughput change |")
        print("|---|---|---|---|---|")
        for b in order_bench:
            off = lat.get(("off", b))
            for a in order_agents:
                if a == "off" or (a, b) not in lat or not off:
                    continue
                d = lat[(a, b)]
                dp50 = statistics.median(d["p50_us"]) - statistics.median(off["p50_us"])
                dp99 = statistics.median(d["p99_us"]) - statistics.median(off["p99_us"])
                thr = (statistics.median(d["ops_per_s"]) / statistics.median(off["ops_per_s"]) - 1) * 100
                print(f"| {a} | {b} | {dp50:+.1f} | {dp99:+.1f} | {thr:+.2f} % |")

    if hooks:
        print("\n### Kernel hook cost (bpf_stats run_time_ns / run_cnt, all rounds)\n")
        print("| agent | traffic | hook | calls | ns per call |")
        print("|---|---|---|---|---|")
        for (a, b, p), (c, t) in sorted(hooks.items(), key=lambda kv: (order_agents.index(kv[0][0]),
                                                                          order_bench.index(kv[0][1]), kv[0][2])):
            print(f"| {a} | {b} | {p} | {c} | {t / c:.0f} |")

    if res:
        print("\n### Agent resource use while under load\n")
        print("CPU % is of one core, measured over each phase. The metadata phases are a")
        print("deliberate flood (thousands of requests per second, each one an alert), so")
        print("they are a worst case; the rr phase is ordinary traffic with no alerts.\n")
        print("| agent | traffic | median CPU % | max CPU % | max RSS (MB) |")
        print("|---|---|---|---|---|")
        for (a, b), v in res.items():
            cpus = [x[0] for x in v]
            print(f"| {a} | {b} | {statistics.median(cpus):.2f} | {max(cpus):.2f} | {max(x[1] for x in v) / 1024:.1f} |")


if __name__ == "__main__":
    main(sys.argv[1])
