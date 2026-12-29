This is a Blood workspace (`workspace.blood`): the root package `bleaks` plus `pkg/expr` (Expr
interpreter for filters), `pkg/tok` (cl100k tokenizer) and `pkg/regex` (regex engine, lazy DFA).
Run `blood guide` for syntax/laws, `blood guide std` for typed stdlib signatures, and `blood guide list` for all topics.

## What bleaks is
bleaks is a port of betterleaks v2.0.3 (the successor of gitleaks, by the same author) to Blood,
and it must be faster than betterleaks on every workload. The command line, config schema, rules,
detection semantics, sources and report follow betterleaks; gitleaks compatibility is not a goal.

- Semantics spec: `docs/SPEC.md` (written from the betterleaks source; cite it when you implement something).
- Parity target: for the same input and flags, bleaks' findings equal betterleaks' findings as multisets of
  (path, start line, start column, rule id, secret), and the JSON report has the same fields and scan block.
- Out of scope: live validation/analysis/revocation (`-v`, `-a`, `revoke`), remote sources
  (github, gitlab, s3, url, container, huggingface), `redact`, `stdin --git-diff`.

## The reference
Parity work compares bleaks with betterleaks itself. Set it up next to this repository:

```sh
git clone --branch v2.0.3 --depth 1 https://github.com/betterleaks/betterleaks ../betterleaks
```

and download the 2.0.3 release binary for your platform from
<https://github.com/betterleaks/betterleaks/releases/tag/v2.0.3> (check it against `checksums.txt`).
Put `betterleaks` on `PATH` or point `BLEAKS_ORACLE` at it. The tools read these variables:

- `BETTERLEAKS_SRC`: the v2.0.3 source tree (default `../betterleaks`).
- `BLEAKS_ORACLE`: the betterleaks 2.0.3 binary (default `betterleaks` on `PATH`).
- `BLEAKS_CORPORA`: the benchmark corpora (default `/tmp/bleak-benchmark-corpora.noindex`). bleak's
  harness prepares them: `python3 tools/bench/run_all.py --prepare` in a clone of
  <https://github.com/ricardo-devis-agullo/bleak> (needs git, npm and network access).

## Layout
- `cli/`: the command line (`bleaks.main` in `cli/main.blood`): Kong-style parsing (`args.blood`),
  logger, help, the fs/stdin drivers and output (`scan.blood`, `output.blood`), git (`git.blood`),
  `config` and `fingerprint` (`config_cmd.blood`).
- `sources/`: fs walker and chunking (`fs.blood`, `chunks.blood`), git remote links (`remote.blood`),
  git history without running git (`history/`), archive expansion (`archive/`).
- `config/`, `detect/`, `codec/`, `guards/`: configuration and detection. `report/v2/`: report model,
  JSON/JSONL writers, pretty output, redaction.

## Working rules
- Keep `blood check` green. Run the tests of the modules you touched (`blood test <file or dir>`, `-k <name>`).
  `blood test --skip-tag corpora` is the whole suite without the corpus-backed guard test.
- Never commit real secrets; test secrets must be fake. Leave the files generated from betterleaks'
  config and code (`config/default_*.blood`, `config/precompiled.blood`, `guards/table.blood`,
  `pkg/tok/data_*.blood`) to their generators.
- Port behaviour from the betterleaks source and confirm it against the oracle binary; where they
  disagree, the binary wins.

## Build and parity
- `blood build bleaks.main -o /tmp/bleaks-bin` (a few minutes cold, seconds when cached).
- `cd tools/parity && python3 run_parity.py --candidate /tmp/bleaks-bin`: 22 cases (fs corpora, git
  gitleaks-history, stdin, each with a `--max-decode-depth 0` variant); every row must say identical.
- `cd tools/parity && python3 fixtures.py check --candidate /tmp/bleaks-bin`: 64 goldens from betterleaks'
  testdata, report and exit code.
- `cd tools/parity && python3 bench.py --candidate /tmp/bleaks-bin --max-load 4`: interleaved timings.
  Check `uptime` and read timings against the load.

## Build-time regexes
`config/precompiled.blood` holds every regex of the embedded default config as a `const` the compiler evaluates (startup 36 ms -> 3 ms). Config loading looks patterns up by source text, so a stale table is only slower, never wrong: patterns it lacks compile at run time. After changing the default config or the pattern rewriting in `config/syntax.blood`, regenerate it:
`blood build bleaks.config.dump.main -o /tmp/dump && /tmp/dump | python3 tools/gen_precompiled.py > config/precompiled.blood`.
A cold build evaluates ~400 consts (30-60 s); the store caches them afterwards.
Two more generated files come from the default config: `config/default_built.blood` (the decoded
rules as Blood code, so startup skips the TOML parse) and `config/default_hashes.blood` (config and
rule hashes). Both are used only while `DEFAULT_CONFIG` has the length they were generated from, and
config tests compare them with the computed values. After changing the default config
(`tools/gen_default_config.py` regenerates it from `$BETTERLEAKS_SRC/config/betterleaks.toml`), regenerate:
`blood build bleaks.config.dumpcfg.main -o /tmp/dumpcfg && /tmp/dumpcfg > config/default_built.blood`, then
`blood build bleaks.config.dumphash.main -o /tmp/dumphash && /tmp/dumphash > config/default_hashes.blood`.
`guards/README.md` covers `guards/table.blood`; `pkg/tok/AGENTS.md` covers the tokenizer tables.

## Measuring
- `tools/bench/bench.py N label1 'cmd1' label2 'cmd2' ...`: label/command pairs, interleaved runs, medians (no shell; set env with `env X=1 cmd`).
- `bleaks fs DIR -l debug` logs the walk time; `blood build bleaks.dev.main` is a detection-only scanner,
  `bleaks.dev.prof.main` times each rule.
- `BLOOD_THREADS=N` limits the worker threads.
- CPU profiles on Linux without perf: `blood build bleaks.main --symbols -o /tmp/b`,
  `LD_PRELOAD=/usr/lib/libprofiler.so CPUPROFILE=/tmp/p.prof BLOOD_THREADS=1 /tmp/b fs DIR ...`
  (gperftools), then `go tool pprof -top /tmp/b /tmp/p.prof` (`-list FUNC` for lines, `-peek FUNC` for callers).
