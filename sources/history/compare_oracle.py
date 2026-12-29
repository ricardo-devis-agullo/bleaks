#!/usr/bin/env python3
"""Compare bleaks' history fragments with the official betterleaks binary.

usage: compare_oracle.py --oracle BETTERLEAKS --dump BLEAKS_DUMP REPO [ARGS...]

Runs `betterleaks git REPO ARGS` with a one-rule config, `(?s)\\A.+`, which reports every
fragment once: its commit, path, start line and text (cut at the first ill-formed byte and
trimmed of newlines). Runs `dump REPO ARGS --secrets` and compares the two multisets.
"""
import argparse, collections, json, os, subprocess, sys, tempfile

def fnv(b):
    h = 14695981039346656037
    for c in b:
        h = ((h ^ c) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return f"{h:016x}"

ap = argparse.ArgumentParser()
ap.add_argument("--oracle", required=True)
ap.add_argument("--dump", required=True)
ap.add_argument("repo")
ap.add_argument("args", nargs=argparse.REMAINDER)
a = ap.parse_args()
with tempfile.TemporaryDirectory() as tmp:
    cfg = os.path.join(tmp, "frag.toml")
    open(cfg, "w").write('[[rules]]\nid = "frag"\ndescription = "whole fragment"\nregex = \'\'\'(?s)\\A.+\'\'\'\n')
    out = os.path.join(tmp, "out.json")
    subprocess.run([a.oracle, "git", a.repo, *a.args, "-c", cfg, "--max-decode-depth", "0", "--max-archive-depth", "0", "--no-allow-signatures",
                    "-o", out, "-s", "--no-color", "-l", "error"], check=False)
    findings = json.load(open(out))["findings"]
oracle = collections.Counter()
for f in findings:
    at = f["attributes"]
    oracle[(at["git.sha"], f["location"].get("path", ""), str(f["location"]["start_line"]), fnv(f["match"]["value"].encode()))] += 1
p = subprocess.run([a.dump, a.repo, *a.args, "--secrets"], stdout=subprocess.PIPE, check=True)
mine = collections.Counter(tuple(l.split("\t")) for l in p.stdout.decode().splitlines())
missing, extra = oracle - mine, mine - oracle
print(f"oracle {sum(oracle.values())} findings, bleaks {sum(mine.values())}; missing {sum(missing.values())}, extra {sum(extra.values())}")
for k in list(missing)[:10]:
    print("  - ", *k)
for k in list(extra)[:10]:
    print("  + ", *k)
sys.exit(1 if missing or extra else 0)
