This is a Blood package (`package.blood` + `.blood` files).
Run `blood guide` for syntax/laws, `blood guide std` for typed stdlib signatures, and `blood guide list` for all topics.
Run `blood check` and `blood test` after edits (both auto-sync disk).

## What tok is
betterleaks v2.0.3's token-efficiency filters, with results identical to Go for any input bytes:
`count_tokens` (cl100k_base, `internal/tokenizer`), `token_ratio` and `fails_token_efficiency`
(`internal/exprruntime/bindings_filter.go`), `contains_word` (`internal/words`).

- `pretok.blood`: the pre-tokenizer regex written out by hand (regexp2 backtracking semantics).
- `bpe.blood`: rank lookup and byte-pair merging. `words.blood`: word search over a DAWG.
- `data_*.blood` and `diff_fixture_tests.blood` are generated; do not edit them by hand.

## Data tables
Big tables are `const Vec<T>`: in dev builds a `const [T; N]` is copied at every use, and a
`const Vec<u8>` longer than ~500k elements is refused, so token bytes are packed into `Vec<u64>`.
Regenerate with Go 1.26 and a betterleaks v2.0.3 checkout (`BL`, default `../betterleaks` next to
this repository):

```sh
BL=${BETTERLEAKS_SRC:-../../../betterleaks}
D=/tmp/tokdiff; mkdir -p $D && cp -r tools/difftest/* $D/
cp -r $BL/internal/{tokenizer,words} $D/ && rm $D/*/*_test.go
(cd $D && go run ./cmd/unitab > unitab.txt && go run ./cmd/fixture > fixture.tsv)
python3 tools/gen_tables.py $BL $D/unitab.txt $D/fixture.tsv
```

`token_hash`/`short_hash` in `bpe.blood` must stay equal to `token_hash` in `tools/gen_tables.py`.

## Measuring
`blood bench` (release); Go baseline: `cd /tmp/tokdiff && go test -run TestStartup -v -bench .`.
