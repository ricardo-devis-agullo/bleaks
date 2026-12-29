#!/usr/bin/env python3
"""Interleaved wall-clock benchmark for CLI commands.

usage: bench.py N label1 'cmd1' label2 'cmd2' ...
Runs each command once per round, in rotating order, for N rounds after 2 warmup rounds.
Reports median / p10 / p90 wall time (ms) and medians of bleak's stderr timings
(init/walk/scan) when present. Prints a JSON line per command too.
"""
import json
import shlex
import re
import statistics
import subprocess
import sys
import time


def run(cmd):
    t0 = time.perf_counter()
    p = subprocess.run(shlex.split(cmd), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    t1 = time.perf_counter()
    parts = {}
    for k, v in re.findall(r"(\w+)=(\d+)us", p.stderr):
        parts[k] = int(v) / 1000.0
    return (t1 - t0) * 1000.0, parts


def pct(xs, q):
    xs = sorted(xs)
    i = max(0, min(len(xs) - 1, int(round(q * (len(xs) - 1)))))
    return xs[i]


def main():
    n = int(sys.argv[1])
    pairs = list(zip(sys.argv[2::2], sys.argv[3::2]))
    walls = {l: [] for l, _ in pairs}
    parts = {l: {} for l, _ in pairs}
    for r in range(n + 2):
        order = pairs[r % len(pairs):] + pairs[: r % len(pairs)]
        for label, cmd in order:
            w, p = run(cmd)
            if r < 2:
                continue
            walls[label].append(w)
            for k, v in p.items():
                parts[label].setdefault(k, []).append(v)
    for label, _ in pairs:
        ws = walls[label]
        extra = " ".join(f"{k}={statistics.median(v):.1f}" for k, v in parts[label].items())
        print(f"{label:28s} wall median={statistics.median(ws):7.1f}ms p10={pct(ws, 0.1):7.1f} p90={pct(ws, 0.9):7.1f} n={len(ws)}  {extra}")
        print("JSON " + json.dumps({"label": label, "wall": ws, "parts": parts[label]}))


main()
