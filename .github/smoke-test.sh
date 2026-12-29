#!/usr/bin/env bash
# Scan a planted fake key with a built bleaks binary: exit code, rule, path, redaction and stdin.
set -euo pipefail
bleaks="$1"
work=$(mktemp -d)
mkdir -p "$work/src/app"
key="AKIA""LALEMEL33243OLIA"
printf 'const a = 1;\nconst key = "%s";\n' "$key" > "$work/src/app/index.js"
cd "$work"
set +e
"$bleaks" fs src --no-banner -l error --redact -o "$work/report.json"
code=$?
set -e
[ "$code" = 1 ] || { echo "expected exit code 1 for a leak, got $code" >&2; exit 1; }
grep -q '"rule_id": "aws-access-token"' "$work/report.json"
grep -Eq '"path": "src(/|\\\\)app(/|\\\\)index\.js"' "$work/report.json"
grep -q '"start_line": 2' "$work/report.json"
grep -q '"num_findings": 1' "$work/report.json"
if grep -q "$key" "$work/report.json"; then echo "the secret was not redacted" >&2; exit 1; fi
set +e
printf 'key = "%s"\n' "$key" | "$bleaks" stdin --no-banner -l error -o "$work/stdin.jsonl"
code=$?
set -e
[ "$code" = 1 ] || { echo "expected exit code 1 for a leak on stdin, got $code" >&2; exit 1; }
grep -q '"rule_id":"aws-access-token"' "$work/stdin.jsonl" || grep -q '"rule_id": "aws-access-token"' "$work/stdin.jsonl"
printf 'nothing here\n' > "$work/src/app/index.js"
"$bleaks" fs src --no-banner -l error
"$bleaks" version
echo "smoke test passed"
