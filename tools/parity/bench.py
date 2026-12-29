#!/usr/bin/env python3
"""Interleaved timing of oracle vs candidate on the benchmark corpora.

usage: bench.py --candidate PATH [--oracle PATH] [-n 7] [--warmup 2] [--cases a,b] [--max-load 4.0]
Per case: wait until the 1-minute load average is under --max-load, run warmups, then N rounds
in rotating order. Prints a markdown table (median/p10/p90 ms, ratio = oracle/candidate median).
"""
import argparse
import os
import re
import statistics
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from run_parity import CORPORA, ORACLE, cases  # noqa: E402


def load1():
    out = subprocess.run(["uptime"], capture_output=True, text=True).stdout
    m = re.search(r"load averages?:\s*([\d.,]+)", out)
    return float(m.group(1).replace(",", ".").rstrip(".")) if m else 0.0


def wait_load(limit):
    while (l := load1()) >= limit:
        print(f"  load {l:.2f} >= {limit}, waiting…", file=sys.stderr)
        time.sleep(15)


def pct(xs, q):
    xs = sorted(xs)
    return xs[max(0, min(len(xs) - 1, int(round(q * (len(xs) - 1)))))]


REPORT = os.path.join("/tmp", f"bleaks-bench-{os.getpid()}.json")


def once(binary, args, stdin_file):
    stdin = open(os.path.join(CORPORA, stdin_file), "rb") if stdin_file else subprocess.DEVNULL
    t0 = time.perf_counter()
    p = subprocess.run([binary] + args + ["-o", REPORT, "-s", "--no-color", "-l", "error"], cwd=CORPORA,
                       stdin=stdin, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    dt = (time.perf_counter() - t0) * 1000
    if stdin_file:
        stdin.close()
    if p.returncode not in (0, 1) or b"FTL" in p.stderr:
        sys.exit(f"{binary} {' '.join(args)} failed: {p.stderr.decode(errors='replace')[-500:]}")
    return dt


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--candidate", required=True)
    ap.add_argument("--oracle", default=ORACLE)
    ap.add_argument("-n", type=int, default=7)
    ap.add_argument("--warmup", type=int, default=2)
    ap.add_argument("--cases")
    ap.add_argument("--max-load", type=float, default=4.0)
    a = ap.parse_args()
    all_cases = cases()
    sel = a.cases.split(",") if a.cases else list(all_cases)
    bins = [("oracle", os.path.abspath(a.oracle)), ("candidate", os.path.abspath(a.candidate))]
    rows = []
    for name in sel:
        args, sf = all_cases[name]
        wait_load(a.max_load)
        print(f"{name}…", file=sys.stderr)
        t = {l: [] for l, _ in bins}
        for r in range(a.warmup + a.n):
            order = bins[r % 2:] + bins[:r % 2]
            for label, b in order:
                ms = once(b, args, sf)
                if r >= a.warmup:
                    t[label].append(ms)
        mo, mc = statistics.median(t["oracle"]), statistics.median(t["candidate"])
        rows.append((name, mo, pct(t["oracle"], .1), pct(t["oracle"], .9),
                     mc, pct(t["candidate"], .1), pct(t["candidate"], .9), mo / mc))
    print("| case | oracle median ms | p10 | p90 | candidate median ms | p10 | p90 | speedup (oracle/candidate) |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|")
    for r in rows:
        print(f"| {r[0]} | " + " | ".join(f"{x:.1f}" for x in r[1:7]) + f" | {r[7]:.2f}x |")


if __name__ == "__main__":
    main()
