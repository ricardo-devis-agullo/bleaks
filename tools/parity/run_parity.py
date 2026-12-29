#!/usr/bin/env python3
"""Run oracle (betterleaks 2.0.3) and a candidate on the benchmark corpora and compare reports.

usage: run_parity.py --candidate PATH [--oracle PATH] [--out DIR] [--cases a,b,...] [--list]
Each case also runs a --max-decode-depth 0 variant (case name suffix "@d0").
"""
import argparse
import os
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from compare import compare  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
# The oracle: a betterleaks 2.0.3 release binary (BLEAKS_ORACLE, else `betterleaks` on PATH).
ORACLE = os.environ.get("BLEAKS_ORACLE") or shutil.which("betterleaks") or "betterleaks"
CORPORA = os.environ.get("BLEAKS_CORPORA") or "/tmp/bleak-benchmark-corpora.noindex"
FS = ["npm-packages", "vscode", "kubernetes", "huge-minified", "many-tiny", "dense-secrets",
      "edge-cases", "web-bundle", "gitleaks-repo-dir"]


def cases():
    out = {}
    for c in FS:
        out[c] = (["fs", c], None)
    out["git:gitleaks-history"] = (["git", "gitleaks-history", "--revision", "v8.30.1"], None)
    out["stdin:huge-minified"] = (["stdin"], "huge-minified/bundle.js")
    return out


def run(binary, args, stdin_file, report):
    cmd = [binary] + args + ["-o", report, "-s", "--no-color", "-l", "error"]
    stdin = open(os.path.join(CORPORA, stdin_file), "rb") if stdin_file else subprocess.DEVNULL
    t0 = time.perf_counter()
    p = subprocess.run(cmd, cwd=CORPORA, stdin=stdin, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    dt = time.perf_counter() - t0
    if stdin_file:
        stdin.close()
    if p.returncode not in (0, 1) or not os.path.exists(report):
        sys.stderr.write(f"!! {' '.join(cmd)} exited {p.returncode}\n{p.stderr.decode(errors='replace')[-2000:]}\n")
    return dt


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--candidate", required=True)
    ap.add_argument("--oracle", default=ORACLE)
    ap.add_argument("--out", default=os.path.join("/tmp", "bleaks-parity"))
    ap.add_argument("--cases", help="comma-separated case names (with or without @d0)")
    ap.add_argument("--no-d0", action="store_true", help="skip the --max-decode-depth 0 variants")
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args()
    all_cases = {}
    for name, (args, sf) in cases().items():
        all_cases[name] = (args, sf)
        if not a.no_d0:
            all_cases[name + "@d0"] = (args + ["--max-decode-depth", "0"], sf)
    if a.list:
        print("\n".join(all_cases))
        return
    if a.cases:
        want = a.cases.split(",")
        sel = [n for n in all_cases if n in want or n.split("@")[0] in want]
        missing = [w for w in want if not any(n == w or n.split("@")[0] == w for n in all_cases)]
        if missing:
            sys.exit(f"unknown cases: {missing}")
    else:
        sel = list(all_cases)
    os.makedirs(a.out, exist_ok=True)
    rows, all_ok = [], True
    for name in sel:
        args, sf = all_cases[name]
        safe = name.replace(":", "_").replace("@", "_")
        ro, rc = os.path.join(a.out, safe + ".oracle.json"), os.path.join(a.out, safe + ".candidate.json")
        for r in (ro, rc):
            if os.path.exists(r):
                os.remove(r)
        to = run(os.path.abspath(a.oracle), args, sf, ro)
        tc = run(os.path.abspath(a.candidate), args, sf, rc)
        diff = os.path.join(a.out, safe + ".diff.txt")
        try:
            with open(diff, "w") as fh:
                ok, no, nc = compare(ro, rc, out=fh)
        except Exception as e:  # missing or malformed report
            ok, no, nc = False, "?", "?"
            with open(diff, "a") as fh:
                fh.write(f"compare failed: {e}\n")
        all_ok &= ok
        rows.append((name, no, nc, "yes" if ok else "NO", f"{to:.2f}", f"{tc:.2f}"))
        print(f"{name}: oracle={no} candidate={nc} identical={'yes' if ok else 'NO'}", file=sys.stderr)
    print("| case | oracle findings | candidate findings | identical | oracle s | candidate s |")
    print("|---|---:|---:|---|---:|---:|")
    for r in rows:
        print("| " + " | ".join(map(str, r)) + " |")
    print(f"\nreports and diffs: {a.out}")
    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    main()
