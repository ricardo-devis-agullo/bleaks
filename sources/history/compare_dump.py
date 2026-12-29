#!/usr/bin/env python3
"""Compare the history fragments of bleaks against betterleaks' own gogit source.

usage: compare_dump.py --ref FRAGDUMP_REF --dump BLEAKS_DUMP [--repeat N] REPO[::ARGS] ...

FRAGDUMP_REF is a small Go program built against a betterleaks v2.0.3 checkout that runs
`gogit.Source.Fragments` and prints one sorted line per fragment (sha, resource, path, start
line, fnv64 of the text with ill-formed bytes replaced by 0x1A, length, blob, author, dates,
fnv64 of the message). BLEAKS_DUMP is `blood build bleaks.sources.history.dump.main`.
ARGS are extra flags in the dump's syntax, separated by spaces, e.g.
`repo::--revision v1..v2 --include commit-messages`. betterleaks' rename pairing breaks
score ties through Go map order, so a mismatch is rechecked against up to N reference runs.
"""
import argparse
import subprocess
import sys

REF_FLAGS = {"--revision": "-revision", "--include": "-include", "--exclude": "-exclude",
             "--max-commits": "-max-commits"}


def run(cmd):
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return p.returncode, p.stdout.decode(errors="replace"), p.stderr.decode(errors="replace")


def ref_cmd(ref, repo, args):
    out = [ref]
    i = 0
    while i < len(args):
        if args[i] in REF_FLAGS:
            out += [REF_FLAGS[args[i]], args[i + 1]]
            i += 2
        else:
            i += 1
    return out + [repo]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ref", required=True)
    ap.add_argument("--dump", required=True)
    ap.add_argument("--repeat", type=int, default=20)
    ap.add_argument("cases", nargs="+")
    a = ap.parse_args()
    failed = 0
    for case in a.cases:
        repo, _, extra = case.partition("::")
        args = extra.split() if extra else []
        rc_m, mine, err_m = run([a.dump, repo] + args)
        rc_r, ref, err_r = run(ref_cmd(a.ref, repo, args))
        ok = rc_m == rc_r and mine == ref
        tries = 1
        while not ok and rc_m == rc_r == 0 and tries < a.repeat:
            _, ref, _ = run(ref_cmd(a.ref, repo, args))
            ok = mine == ref
            tries += 1
        n = mine.count("\n")
        if ok:
            note = f" (matched reference run {tries})" if tries > 1 else ""
            print(f"OK    {case}: {n} fragments{note}")
            continue
        failed += 1
        print(f"FAIL  {case}: exit {rc_m} vs {rc_r}; {n} vs {ref.count(chr(10))} fragments")
        if err_m.strip() or err_r.strip():
            print(f"   bleaks: {err_m.strip()[:300]}\n   ref:    {err_r.strip()[:300]}")
        ml, rl = set(mine.splitlines()), set(ref.splitlines())
        for line in sorted(rl - ml)[:5]:
            print("   - " + line[:200])
        for line in sorted(ml - rl)[:5]:
            print("   + " + line[:200])
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
