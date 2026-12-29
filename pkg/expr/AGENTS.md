This is a Blood package (`package.blood` + `.blood` files).
Run `blood guide` for syntax/laws, `blood guide std` for typed stdlib signatures, and `blood guide list` for all topics.
Run `blood check` and `blood test` after edits (both auto-sync disk).

## This package

- Expr (expr-lang/expr v1.17.8) interpreter for betterleaks v2.0.3 `filter`/`prefilter` programs.
- `blood test` runs everything; `blood check` and `blood lint` must stay clean.
- Speed: `blood test perf_tests.blood --release --show-output` (numbers on stderr; dev builds are ~10x slower).
- Fixtures in `testdata/` come from the real Go implementation: copy `testdata/gen_fixtures_test.go.txt`
  into a betterleaks v2.0.3 checkout as `internal/exprruntime/zz_fixture_test.go`, then
  `BL_FIXTURE_DIR=$PWD/testdata go test ./internal/exprruntime -run TestExportBloodFixtures -count=1`
  (Go 1.26 on arm64: entropy is bit-exact with Go's fused multiply-adds there).
  Then write the `_` of the fake `sbp_` and `sk_live_` tokens in `filters.json` as `\u005f`, so
  secret scanners do not mistake the fixtures for real keys.
