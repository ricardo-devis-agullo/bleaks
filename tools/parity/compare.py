#!/usr/bin/env python3
"""Compare two betterleaks-format reports (JSON envelope or JSONL).

usage: compare.py A.json B.json [--quiet] [--max N]
Exit 0 only when findings and the scan summary (minus timestamps) are identical.
"""
import argparse
import collections
import hashlib
import json
import sys

VOLATILE_SCAN = {"started", "finished"}
# betterleaks itself varies bytes_scanned by a byte or so between identical git runs: reported, not failing
SOFT_SCAN = {"bytes_scanned"}


def load(path):
    with open(path, "rb") as f:
        data = f.read().decode("utf-8")
    s = data.lstrip()
    if not s:
        return [], {}
    try:
        doc = json.loads(s)
        if isinstance(doc, dict) and "findings" in doc:
            return doc.get("findings") or [], doc.get("scan") or {}
        if isinstance(doc, list):
            return doc, {}
    except json.JSONDecodeError:
        pass
    findings, scan = [], {}
    for n, line in enumerate(data.splitlines(), 1):
        if not line.strip():
            continue
        rec = json.loads(line)
        if "finding" in rec:
            findings.append(rec["finding"])
        elif "scan" in rec:
            scan = rec["scan"]
        else:
            raise SystemExit(f"{path}:{n}: unknown JSONL record keys {sorted(rec)}")
    return findings, scan


def flatten(obj, prefix=""):
    out = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.update(flatten(v, f"{prefix}{k}."))
    elif isinstance(obj, list):
        out[prefix[:-1]] = json.dumps(obj, sort_keys=True)
    else:
        out[prefix[:-1]] = obj
    return out


def key(f):
    loc = f.get("location") or {}
    m = f.get("match") or {}
    return (loc.get("path", ""), loc.get("start_line", 0), loc.get("start_column", 0),
            f.get("rule_id", ""), m.get("value", m.get("full", "")))


def sort_key(f):
    loc = f.get("location") or {}
    return key(f) + (loc.get("end_line", 0), loc.get("end_column", 0), json.dumps(f, sort_keys=True))


def mask(s):
    if not isinstance(s, str):
        return repr(s)
    return f"{s[:4]!r}…#{hashlib.sha256(s.encode()).hexdigest()[:10]}(len={len(s)})"


SECRET_FIELDS = {"match.full", "match.value", "match.line", "secret", "match"}


def fmt_key(k):
    return f"{k[0]}:{k[1]}:{k[2]} {k[3]} {mask(k[4])}"


def fmt_val(field, v):
    return mask(v) if field in SECRET_FIELDS or field.startswith("match.groups") else repr(v)


def compare(a_path, b_path, quiet=False, maxn=20, out=sys.stdout):
    fa, sa = load(a_path)
    fb, sb = load(b_path)
    ga, gb = collections.defaultdict(list), collections.defaultdict(list)
    for f in sorted(fa, key=sort_key):
        ga[key(f)].append(f)
    for f in sorted(fb, key=sort_key):
        gb[key(f)].append(f)
    only_a, only_b, field_diffs = [], [], []
    for k in sorted(set(ga) | set(gb), key=lambda k: tuple(map(str, k))):
        la, lb = ga.get(k, []), gb.get(k, [])
        for x, y in zip(la, lb):
            xa, yb = flatten(x), flatten(y)
            for fld in sorted(set(xa) | set(yb)):
                if xa.get(fld, "<absent>") != yb.get(fld, "<absent>"):
                    field_diffs.append((k, fld, xa.get(fld, "<absent>"), yb.get(fld, "<absent>")))
        only_a += [k] * max(0, len(la) - len(lb))
        only_b += [k] * max(0, len(lb) - len(la))
    fsa, fsb = flatten(sa), flatten(sb)
    scan_diffs = [(fld, fsa.get(fld, "<absent>"), fsb.get(fld, "<absent>"))
                  for fld in sorted(set(fsa) | set(fsb))
                  if fld.split(".")[0] not in VOLATILE_SCAN and fsa.get(fld, "<absent>") != fsb.get(fld, "<absent>")]
    soft = [d for d in scan_diffs if d[0] in SOFT_SCAN]
    scan_diffs = [d for d in scan_diffs if d[0] not in SOFT_SCAN]
    identical = not (only_a or only_b or field_diffs or scan_diffs)
    if not quiet:
        p = lambda *x: print(*x, file=out)
        p(f"A: {a_path}: {len(fa)} findings")
        p(f"B: {b_path}: {len(fb)} findings")
        p(f"only in A: {len(only_a)}  only in B: {len(only_b)}  field diffs: {len(field_diffs)}  scan diffs: {len(scan_diffs)}")
        for title, ks in (("only in A", only_a), ("only in B", only_b)):
            if ks:
                p(f"-- {title} (by rule: {dict(collections.Counter(k[3] for k in ks).most_common(10))})")
                for k in ks[:maxn]:
                    p("   " + fmt_key(k))
                if len(ks) > maxn:
                    p(f"   … {len(ks) - maxn} more")
        if field_diffs:
            p(f"-- field diffs (by field: {dict(collections.Counter(d[1] for d in field_diffs).most_common(10))})")
            for k, fld, x, y in field_diffs[:maxn]:
                p(f"   {fmt_key(k)} {fld}: A={fmt_val(fld, x)} B={fmt_val(fld, y)}")
            if len(field_diffs) > maxn:
                p(f"   … {len(field_diffs) - maxn} more")
        if scan_diffs:
            p("-- scan diffs")
            for fld, x, y in scan_diffs[:maxn]:
                p(f"   scan.{fld}: A={x!r} B={y!r}")
        for fld, x, y in soft:
            p(f"   note (not failing): scan.{fld}: A={x!r} B={y!r}")
        p("IDENTICAL" if identical else "DIFFERENT")
    return identical, len(fa), len(fb)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("a")
    ap.add_argument("b")
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--max", type=int, default=20)
    a = ap.parse_args()
    ok, _, _ = compare(a.a, a.b, a.quiet, a.max)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
