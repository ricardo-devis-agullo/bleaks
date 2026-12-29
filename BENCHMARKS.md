# bleaks vs betterleaks

bleaks against the official betterleaks 2.0.3 release (linux x64, checksum verified), same input,
same flags, default settings (decode depth 5, archive depth 8, all cores). Findings are identical
for every row (`tools/parity/run_parity.py`: 22/22 cases; `tools/parity/fixtures.py`: 64/64
betterleaks fixtures, exit codes included), so both tools do the same work.

| workload | betterleaks | bleaks | faster |
|---|---:|---:|---:|
| two JS bundles, 0.8 MB (web-bundle) | 105.0 ms | 13.9 ms | 7.6× |
| edge cases, 1 MB (edge-cases) | 78.5 ms | 12.2 ms | 6.5× |
| gitleaks 8.30.1 tree (gitleaks-repo-dir) | 456.7 ms | 76.6 ms | 6.0× |
| gitleaks git history to v8.30.1 | 629.7 ms | 170.9 ms | 3.7× |
| 71 MB of npm packages | 264.6 ms | 108.0 ms | 2.5× |
| vscode 1.107.1 | 501.3 ms | 226.6 ms | 2.2× |
| one 50 MB minified file | 176.1 ms | 80.1 ms | 2.2× |
| same file on stdin | 183.6 ms | 89.3 ms | 2.1× |
| 2 MB of dense fake secrets, 17,097 findings | 467.2 ms | 249.5 ms | 1.9× |
| kubernetes 1.34.9 (incl. .git pack and archives) | 753.1 ms | 440.5 ms | 1.7× |
| 50,000 files of 1 KB | 174.8 ms | 102.4 ms | 1.7× |

Startup (`fs` on an empty directory): betterleaks 41.6 ms, bleaks 9.9 ms.

## Method

- Machine: Intel Core i5-9600K (6 cores, no SMT), 62 GiB RAM, Linux 7.2, CPU governor
  `powersave`. bleaks built with Blood 0.0.23 (`blood build bleaks.main`, the v0.1.0 source).
- `tools/parity/bench.py --candidate <bleaks> -n 10 --warmup 2 --max-load 1.5`: 2 warmup rounds,
  then 10 rounds alternating the two tools; medians of wall time. Before each case the harness waits
  until the one-minute load average is below 1.5. Warm page cache.
- Corpora: the public corpora of [bleak's benchmark](https://github.com/ricardo-devis-agullo/bleak/blob/main/BENCHMARKS.md)
  (`/tmp/bleak-benchmark-corpora.noindex`, prepared by bleak's `tools/bench/run_all.py --prepare`: pinned npm lockfile, vscode 1.107.1, kubernetes
  1.34.9, gitleaks v8.30.1 tree and history, generated files).
- Each row's p10–p90 spread is in the raw output; all bleaks spreads were within ±3%. betterleaks'
  kubernetes runs varied most (678–954 ms).

## Where the speed comes from

- Regex: an RE2-style lazy DFA in the vendored engine (`pkg/regex`), faster than go-re2 on every
  betterleaks rule, with per-worker scratch state.
- betterleaks' own keyword windows and guards, generated from its analysis code (`guards/`), so each
  regex searches only near its keywords.
- Filters: an Expr interpreter (`pkg/expr`) that evaluates the default filters 2–48× faster than
  betterleaks, and a cl100k tokenizer (`pkg/tok`) with build-time tables.
- A decoder that skips 16 bytes at a time with SIMD masks, table-driven UTF-8 cleanup, git history
  read from pack files without running git, parallel walking, chunking and output, and default rules,
  regexes and hashes generated at build time.

These are single-machine numbers; macOS and Windows have not been measured.
