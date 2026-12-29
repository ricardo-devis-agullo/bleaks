#!/usr/bin/env python3
"""Generate report/v2/literal_tests.blood from oracle reports.

Each test builds the oracle's findings as ReportFinding literals and checks that the writers
reproduce the oracle file byte for byte. Run from the bleaks package root:
    python3 report/v2/testdata/gen_literal_tests.py > report/v2/literal_tests.blood
"""
import json
import os

ORACLE = "report/v2/testdata/oracle"
CASES = ["fs.json", "fs.jsonl", "git.json", "git.jsonl", "stdin.json", "stdin.jsonl",
         "empty.json", "empty.jsonl", "attrs.json", "fs_ctx1l.json", "fs_hmac.json", "incomplete.json"]


def lit(s):
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "$":
            out.append("$$")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif o < 0x20 or o == 0x7F or o in (0x2028, 0x2029):
            out.append("\\u{%x}" % o)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def raw(s):
    hashes = "#"
    while ('"' + hashes) in s:
        hashes += "#"
    return "r%s\"%s\"%s" % (hashes, s, hashes)


def strs(xs):
    return "[" + ", ".join(lit(x) for x in xs) + "]"


def pairs(d):
    return "[" + ", ".join("Pair { key: %s, value: %s }" % (lit(k), lit(v)) for k, v in d.items()) + "]"


def location(l, ind):
    fields = []
    for k in ("path",):
        if k in l:
            fields.append("path: %s" % lit(l[k]))
    for k in ("start_line", "end_line", "start_column", "end_column"):
        if k in l:
            fields.append("%s: %d" % (k, l[k]))
    return "ReportLocation { %s }" % ", ".join(fields) if fields else "ReportLocation {}"


def match(m, ind, raw_entropy):
    fields = ["full: %s" % lit(m["full"]), "value: %s" % lit(m["value"])]
    if raw_entropy:
        fields.append("entropy: %s" % lit(raw_entropy))
    if "fingerprint" in m:
        fields.append("fingerprint: %s" % lit(m["fingerprint"]))
    if "captures" in m:
        fields.append("captures: %s" % pairs(m["captures"]))
    if "context" in m:
        fields.append("context: %s" % lit(m["context"]))
    sep = ",\n" + ind + "    "
    return "ReportMatch {\n" + ind + "    " + sep.join(fields) + ",\n" + ind + "}"


def finding(f, ents, ind):
    i2 = ind + "    "
    fields = ["rule_id: %s" % lit(f["rule_id"])]
    if "rule_hash" in f:
        fields.append("rule_hash: %s" % lit(f["rule_hash"]))
    fields.append("description: %s" % lit(f["description"]))
    fields.append("confidence: %s" % lit(f["confidence"]))
    if "encodings" in f:
        fields.append("encodings: %s" % strs(f["encodings"]))
    if "decode_depth" in f:
        fields.append("decode_depth: %d" % f["decode_depth"])
    fields.append("matched: %s" % match(f["match"], i2, ents.pop(0)))
    if "attributes" in f:
        fields.append("attributes: %s" % pairs(f["attributes"]))
    fields.append("location: %s" % location(f["location"], i2))
    if "component_sets" in f:
        sets = []
        for s in f["component_sets"]:
            comps = []
            for c in s["components"]:
                cf = []
                if "rule_hash" in c:
                    cf.append("rule_hash: %s" % lit(c["rule_hash"]))
                cf.append("rule_id: %s" % lit(c["rule_id"]))
                if c.get("optional"):
                    cf.append("optional: true")
                cf.append("matched: %s" % match(c["match"], i2 + "        ", ents.pop(0)))
                cf.append("location: %s" % location(c["location"], i2))
                if "encodings" in c:
                    cf.append("encodings: %s" % strs(c["encodings"]))
                if "decode_depth" in c:
                    cf.append("decode_depth: %d" % c["decode_depth"])
                comps.append("ComponentFinding { " + ", ".join(cf) + " }")
            sets.append("ComponentSet { components: [" + ", ".join(comps) + "] }")
        fields.append("component_sets: [" + ", ".join(sets) + "]")
    if f.get("component_sets_truncated"):
        fields.append("component_sets_truncated: true")
    if "tags" in f:
        fields.append("tags: %s" % strs(f["tags"]))
    return "ReportFinding {\n" + i2 + (",\n" + i2).join(fields) + ",\n" + ind + "}"


def collect(obj, out):
    """The entropy numbers as written, in document order."""
    if isinstance(obj, dict):
        if "full" in obj and "value" in obj:
            e = obj.get("entropy")
            out.append(e[1] if isinstance(e, tuple) else (str(e) if e is not None else ""))
        for v in obj.values():
            collect(v, out)
    elif isinstance(obj, list):
        for v in obj:
            collect(v, out)


def load(text):
    return json.loads(text, parse_float=lambda s: ("NUM", s))


def scan_lit(s, ind):
    src = s["source"]
    fields = ["state: %s" % lit(s["state"]), "source_type: %s" % lit(src["type"])]
    if "targets" in src:
        fields.append("targets: %s" % strs(src["targets"]))
    fields += ["started: %s" % lit(s["started"]), "finished: %s" % lit(s["finished"]),
               "betterleaks_version: %s" % lit(s["betterleaks_version"]),
               "config_hash: %s" % lit(s["config_hash"]), "bytes_scanned: %d" % s["bytes_scanned"]]
    return "ScanSummary {\n" + ind + "    " + (",\n" + ind + "    ").join(fields) + ",\n" + ind + "}"


def strip_num(obj):
    if isinstance(obj, tuple):
        return obj[1]
    if isinstance(obj, dict):
        return {k: strip_num(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [strip_num(v) for v in obj]
    return obj


def main():
    print("namespace bleaks.report.v2")
    print()
    print("// Generated by report/v2/testdata/gen_literal_tests.py from the oracle reports in")
    print("// report/v2/testdata/oracle. Do not edit by hand.")
    for case in CASES:
        text = open(os.path.join(ORACLE, case), encoding="utf-8").read()
        name = case.replace(".", "_").upper()
        jsonl = case.endswith(".jsonl")
        if jsonl:
            lines = [load(l) for l in text.split("\n") if l]
            findings = [l["finding"] for l in lines if "finding" in l]
            scan = [l["scan"] for l in lines if "scan" in l][0]
        else:
            doc = load(text)
            findings, scan = doc["findings"], doc["scan"]
        ents = []
        for f in findings:
            collect(f, ents)
        findings = [strip_num(f) for f in findings]
        print()
        print("priv const %s: str = %s" % (name, raw(text)))
        print()
        print("priv fn %s_findings() -> Vec<ReportFinding> {" % name.lower())
        print("    [")
        for f in findings:
            print("        " + finding(f, ents, "        ") + ",")
        print("    ]")
        print("}")
        print()
        print('test "literal %s" {' % case)
        print("    let findings = %s_findings()" % name.lower())
        print("    let scan = %s" % scan_lit(scan, "    "))
        print("    for f in findings {")
        print("        scan.count(f)")
        print("    }")
        print("    let out = std.bytes.Bytes.new()")
        print("    %s(findings, scan, mut out)" % ("write_jsonl" if jsonl else "write_json"))
        print("    assert out.to_str()? == %s" % name)
        print("}")


if __name__ == "__main__":
    main()
