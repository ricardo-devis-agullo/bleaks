#!/bin/sh
# Regenerate the oracle reports in report/v2/testdata/oracle with betterleaks 2.0.3.
# Run from the bleaks package root. All secrets below are fake.
set -eu
ROOT=$(pwd)
B="${BLEAKS_ORACLE:-betterleaks}"
OUT="$ROOT/report/v2/testdata/oracle"
W=$(mktemp -d /tmp/blr.XXXXXX)
cp report/v2/testdata/cfg.toml "$W/cfg.toml"
cd "$W"
mkdir -p fs empty trunc
printf 'x = 1\nSECRET=h\303\251llo<world>&"q"\\back\\slash\ttab\001ctl\177del\342\200\250ls\n' > fs/a.txt
printf 'SECRET=ab\377cd\303z\n' > fs/bad.txt
printf 'line1\nBEGIN KEY\nabc<def>\nghi&jkl\nEND KEY\ntail\n' > fs/multi.txt
printf 'pk_abcdefgh\nid_11111111\n\nid_22222222\nopt_zzzzzz\n' > fs/comp.txt
printf 'pk_zzzzzzzz id_aaaaaaaa id_bbbbbbbb\n' > fs/comp2.txt
printf 'pem content\n' > fs/k.pem
python3 -c "print('a'*3000 + ' plain_ABCDEFGHIJ ' + 'b'*3000)" > fs/long.txt
printf 'enc %s\n' "$(printf 'SECRET=decoded<v>' | base64)" > fs/enc.txt
printf 'enc2 %s\n' "$(printf 'SECRET=deepdeepdeepdeepdeep' | base64 | tr -d '\n' | base64)" > fs/enc2.txt
printf 'enc3 %s\n' "$(printf 'qk_qqqqqqqq id_rrrrrrrr plain_ABCDEFGHIJ' | base64)" > fs/enc3.txt
printf 'hex %s\n' "$(printf 'SECRET=hexvalhexvalhexval' | xxd -p | tr -d '\n')" > fs/hex.txt
printf 'pct SECRET%%3Dpercent%%3Cv%%3E\n' > fs/pct.txt
printf 'emoji \360\237\230\200 plain_ZZZZZZZZZZ\n' > fs/uni.txt
printf 'pre SECRET=dup\nSECRET=dupdup\n' > fs/dup.txt
printf '\tkey:\tSECRET=tab\there\n' > fs/tabs.txt
printf 'BEGIN KEY\nl1\nl2\nl3\nl4\nl5\nl6\nl7\nEND KEY\n' > fs/big.txt
(cd fs && printf 'plain_QWERTYUIOP\n' > b.txt && zip -q a.zip b.txt && rm b.txt)
python3 -c "
print('qk_trunctru')
for i in range(101): print('id_%08d' % i)
" > trunc/t.txt
rm -rf repo && mkdir repo && cd repo && git init -q
git config user.name 'Ann Dev' && git config user.email 'ann&dev@example.com'
printf 'plain_GITGITGITG\n' > g.txt && git add . 
GIT_AUTHOR_DATE='2024-01-02T03:04:05+01:00' GIT_COMMITTER_DATE='2024-01-02T03:04:05+01:00' git commit -q -m 'first line <subject>

body & more'
printf 'SECRET=gitsecret\n' >> g.txt && git add .
GIT_AUTHOR_DATE='2024-02-02T03:04:05Z' GIT_COMMITTER_DATE='2024-02-02T03:04:05Z' git commit -q -m 'single'
git remote add origin https://github.com/example/repo.git
cd ..
L="-c cfg.toml -s -l error --no-color"
run() { "$B" "$@" || true; }
run fs fs $L -o fs.json
run fs fs $L -o fs.jsonl
run fs fs $L -o fs_r100.json --redact
run fs fs $L -o fs_r50.json --redact=50
run fs fs $L -o fs_r20.jsonl --redact=20
run fs fs $L -o fs_r1.json --redact=1
run fs fs $L -o fs_ctx10c.json --match-context 10C
run fs fs $L -o fs_ctx1l.json --match-context 1L
run fs fs $L -o fs_ctx2l5c.json --match-context 2L,5C
run fs fs $L -o fs_ctx2l.json --match-context 2L
run fs fs $L -o fs_ctx_r50.json --match-context 2L --redact=50
run fs fs $L -o fs_hmac.json --hmac-key k3y
run fs trunc $L -o trunc.json
run git repo $L -o git.json
run git repo $L -o git.jsonl
run git repo $L -o git_r50.json --redact=50
run fs empty $L -o empty.json
run fs empty $L -o empty.jsonl
printf 'SECRET=fromstdin\n' | run stdin $L -o stdin.json
printf 'SECRET=fromstdin\n' | run stdin $L -o stdin.jsonl
printf 'SECRET=x\n' | run stdin $L -o attrs.json --set-attr "path=p<a>th" --set-attr "fs.first_fragment=1" \
  --set-attr "git.message=$(printf 'one\r\ntwo')" --set-attr "msg2=x" --set-attr "k=v\$\\\"q"
run fs fs missing $L -o incomplete.json
rm -f "$OUT"/*
rm -rf "$ROOT/report/v2/testdata/src" && mkdir -p "$ROOT/report/v2/testdata/src" && cp -R fs trunc "$ROOT/report/v2/testdata/src/"
cp ./*.json ./*.jsonl "$OUT/"
"$B" fs fs -c cfg.toml --no-banner -l error --no-color > "$OUT/pretty_fs.txt" || true
"$B" fs fs -c cfg.toml --no-banner -l error --no-color --redact=50 > "$OUT/pretty_fs_r50.txt" || true
"$B" fs fs -c cfg.toml --no-banner -l error --no-color --redact > "$OUT/pretty_fs_r100.txt" || true
COLUMNS=60 "$B" fs fs -c cfg.toml --no-banner -l error > "$OUT/pretty_fs_cols60.txt" || true
script -q /dev/null "$B" fs fs -c cfg.toml --no-banner -l error | perl -pe 's/\r\n/\n/; s/^\^D\x08\x08//' > "$OUT/pretty_fs_color.txt" || true
"$B" fs trunc -c cfg.toml --no-banner -l error --no-color > "$OUT/pretty_trunc.txt" || true
"$B" git repo -c cfg.toml --no-banner -l error --no-color > "$OUT/pretty_git.txt" || true
printf 'SECRET=fromstdin\n' | "$B" stdin -c cfg.toml --no-banner -l error --no-color > "$OUT/pretty_stdin.txt" || true
cd "$ROOT"
rm -rf "$W"
