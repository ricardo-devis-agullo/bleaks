#!/usr/bin/env python3
"""Golden reports from betterleaks' own test fixtures (fake secrets only).

usage:
  fixtures.py gen   [--oracle PATH]     run the oracle on every fixture, write golden/<name>.json
  fixtures.py check --candidate PATH    run the candidate on every fixture, compare against goldens
  fixtures.py list

Fixtures (from the testdata of a betterleaks v2.0.3 checkout: BETTERLEAKS_SRC, default ../betterleaks):
  - fs scan of every testdata/repos/* and testdata/archives/files dir, default config
  - fs scan of each testdata/archives file (zip/tar/7z/...)
  - fs scan of testdata/repos/small with every top-level testdata/config/*.toml and config/valid/*.toml
  - git scan of every repo with a dotGit dir (copied to a temp dir, dotGit renamed to .git)
  - each case also with --max-decode-depth 0
Inputs are copied to a fixed temp workdir so report paths are stable and identical for both binaries.
"""
import argparse
import glob
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from compare import compare  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
TESTDATA = os.path.join(os.environ.get("BETTERLEAKS_SRC") or os.path.join(ROOT, "betterleaks"), "testdata")
# The oracle: a betterleaks 2.0.3 release binary (BLEAKS_ORACLE, else `betterleaks` on PATH).
ORACLE = os.environ.get("BLEAKS_ORACLE") or shutil.which("betterleaks") or "betterleaks"
GOLDEN = os.path.join(HERE, "golden")


def prepare(work):
    """Copy testdata into work/td, materialise git repos. Returns case dict name -> (args, cwd)."""
    td = os.path.join(work, "testdata")
    run_dir = os.path.join(work, "run")  # cwd: config extend paths are "../testdata/..." like in the Go tests
    os.makedirs(run_dir)
    shutil.copytree(TESTDATA, td, symlinks=True)
    cases = {}
    for repo in sorted(glob.glob(os.path.join(td, "repos", "*"))):
        n = os.path.basename(repo)
        dg = os.path.join(repo, "dotGit")
        if os.path.isdir(dg):
            g = os.path.join(work, "git", n)
            shutil.copytree(repo, g, symlinks=True)
            os.rename(os.path.join(g, "dotGit"), os.path.join(g, ".git"))
            cases[f"git-{n}"] = (["git", "."], g)
        cases[f"fs-repos-{n}"] = (["fs", f"../testdata/repos/{n}"], run_dir)
    for a in sorted(glob.glob(os.path.join(td, "archives", "*"))):
        n = os.path.basename(a)
        cases[f"fs-archives-{n}"] = (["fs", f"../testdata/archives/{n}"], run_dir)
    cfgs = sorted(glob.glob(os.path.join(td, "config", "*.toml"))) + sorted(glob.glob(os.path.join(td, "config", "valid", "*.toml")))
    for c in cfgs:
        rel = os.path.relpath(c, run_dir)
        n = os.path.relpath(c, os.path.join(td, "config")).replace("/", "-")[:-5]
        cases[f"fs-config-{n}"] = (["fs", "../testdata/repos/small", "-c", rel], run_dir)
        if "archive" in n:
            cases[f"fs-config-{n}-archives"] = (["fs", "../testdata/archives", "-c", rel], run_dir)
    out = {}
    for k, v in cases.items():
        out[k] = v
        out[k + "@d0"] = (v[0] + ["--max-decode-depth", "0"], v[1])
    return out


def run(binary, args, cwd, report):
    if os.path.exists(report):
        os.remove(report)
    p = subprocess.run([binary] + args + ["-o", report, "-s", "--no-color", "-l", "error"], cwd=cwd,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    return p.returncode, p.stderr.decode(errors="replace")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["gen", "check", "list"])
    ap.add_argument("--oracle", default=ORACLE)
    ap.add_argument("--candidate")
    ap.add_argument("--only", help="comma-separated substrings of case names")
    ap.add_argument("-v", action="store_true", help="print diffs")
    a = ap.parse_args()
    # fixed path: reports embed paths, so goldens must be produced from the same location
    work = os.path.join(tempfile.gettempdir(), "bleaks-parity-fixtures")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    cases = prepare(work)
    if a.only:
        subs = a.only.split(",")
        cases = {k: v for k, v in cases.items() if any(s in k for s in subs)}
    if a.cmd == "list":
        for k, (args, cwd) in cases.items():
            print(f"{k}: {' '.join(args)}  (cwd {os.path.relpath(cwd, work)})")
        return
    if a.cmd == "gen":
        os.makedirs(GOLDEN, exist_ok=True)
        skipped = []
        for k, (args, cwd) in cases.items():
            dst = os.path.join(GOLDEN, k.replace("@", "_") + ".json")
            rc, err = run(os.path.abspath(a.oracle), args, cwd, dst)
            if rc not in (0, 1) or not os.path.exists(dst):
                skipped.append(k)
                print(f"skip {k}: oracle exit {rc}: {err.strip()[-300:]}", file=sys.stderr)
                if os.path.exists(dst):
                    os.remove(dst)
                continue
            # also keep the exit code, which the candidate must reproduce
            with open(dst[:-5] + ".exit", "w") as fh:
                fh.write(f"{rc}\n")
        print(f"wrote {len(cases) - len(skipped)} goldens to {GOLDEN} ({len(skipped)} skipped)")
        return
    if not a.candidate:
        sys.exit("--candidate required")
    fails, total = [], 0
    for k, (args, cwd) in cases.items():
        g = os.path.join(GOLDEN, k.replace("@", "_") + ".json")
        if not os.path.exists(g):
            continue
        total += 1
        rep = os.path.join(work, "out-" + k.replace("@", "_") + ".json")
        rc, err = run(os.path.abspath(a.candidate), args, cwd, rep)
        want_rc = int(open(g[:-5] + ".exit").read()) if os.path.exists(g[:-5] + ".exit") else rc
        try:
            ok, no, nc = compare(g, rep, quiet=not a.v)
        except Exception as e:
            ok, no, nc = False, "?", f"error: {e}"
        ok = ok and rc == want_rc
        print(f"{'ok  ' if ok else 'FAIL'} {k}: golden={no} candidate={nc} exit={rc}/{want_rc}")
        if not ok:
            fails.append(k)
    print(f"\n{total - len(fails)}/{total} fixtures identical")
    sys.exit(1 if fails or not total else 0)


if __name__ == "__main__":
    main()
