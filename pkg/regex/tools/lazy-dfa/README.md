# Lazy DFA differential test and benchmark

Throwaway-grade tools behind the lazy DFA (`../../lazy.blood`). They run through `rx`, which
copies the harness and the regex package to `/tmp/rxh`; everything lands there. `BL` is a
betterleaks v2.0.3 checkout (see the top-level `AGENTS.md`).

```sh
# from pkg/regex
export BL=$(cd ../../../betterleaks && pwd)
tools/lazy-dfa/rx 'python3 extract.py $BL/config/betterleaks.toml'
tools/lazy-dfa/rx 'python3 mkinputs.py $BL 7 /tmp/rxh/inputs 1'
tools/lazy-dfa/rx 'python3 mkinputs.py $BL 11 /tmp/rxh/inputsB 4'
tools/lazy-dfa/rx 'rm -rf bl && cp -r $BL bl && mkdir -p bl/cmd/rxgo && cp go/main.go bl/cmd/rxgo/ && (cd bl && go build -o /tmp/rxh/rxgo ./cmd/rxgo)'
tools/lazy-dfa/rx 'for p in inv cmp dump bench; do blood build h.$p.main -o /tmp/rxh/$p; done'
```

Blood sources end in `.blood.in` so the regex package does not load them; `rx` renames them.

- `h/inv.blood`: which engine bleaks' `compile_regex` picks for each pattern (`kinds.txt`).
- `h/cmp.blood`: lazy DFA against the PikeVM (`Scratch.pike_only`) on every Pike-fallback
  pattern: `find_all`, `is_match` and every match's captures. Must print `mismatches=0`.
- `h/dump.blood` + `go/main.go dump|dumpre2` + `gocmp.py`: every match and capture group of all
  patterns against Go's `regexp` and betterleaks' go-re2; `illcheck.py` shows that the
  differences on ill-formed input all sit next to an ill-formed byte (Go reads it as U+FFFD,
  Blood never matches one).
- `h/bench.blood` + `go/main.go bench` + `benchstats.py`: best-of-N search time per pattern
  and 100 KB input, lazy DFA against the PikeVM, Go `regexp` and go-re2.
