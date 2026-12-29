# Why betterleaks 2.0.3 is faster than bleak 0.1.0, and what bleaks must do about it

Research notes for bleaks (the Blood port of betterleaks). It must end up faster than betterleaks on
every workload. Each section gives the evidence, the change proposed for bleaks, and an estimate of
the gain. The proposals are ranked in [the summary](#ranked-proposals). Each number says which tool
produced it. Throwaway code lives in `/tmp/bleaks-perf`, which is not part of the repo.

## The real gap is about 3x, not 5-20%

The published medians compare bleak (222 gitleaks rules) with betterleaks (506 rules). bleaks will
run betterleaks' rules. To measure that, the reportable betterleaks rules were converted to gitleaks
TOML (id, regex, path, keywords, valueGroup as secretGroup; no filters, components or validation).
bleak 0.1.0 then ran them with `-c` (`/tmp/bleaks-perf/bl-as-gitleaks.toml`, 452 rules).
bleak's regex engine refused 2 patterns, `openweather-api-key` and `retell-api-key.1`: "the pattern
names more classes than one mask holds". bleaks has to fix that too.

| corpus | betterleaks | bleak (gitleaks rules) | **bleak engine + betterleaks rules** |
|---|---|---|---|
| npm-packages | 239 ms | 265 ms | **840 ms** (3.5x) |
| vscode | 451 ms | 432 ms | **1288 ms** (2.9x) |
| kubernetes | 771 ms | 863 ms | **2289 ms** (3.0x) |
| empty dir (startup) | 40 ms | 10 ms | **80 ms** (72 ms to compile 452 regexes at run time) |

Source: `tools/bench/bench.py`, 5 interleaved runs, medians. The empty-dir row comes from
`/usr/bin/time -l`. CPU under `/usr/bin/time -l`, kubernetes: bleak with betterleaks rules took
15.4 s user against 3.45 s for betterleaks. huge-minified: 3.04 s against 0.60 s.

The last column still flatters bleaks. betterleaks' semantics (docs/SPEC.md §2.2) also scan `.git/`
and binary files, and expand archives (default depth 8). On kubernetes, betterleaks scans 479 MB:
225 MB with `--max-archive-depth 0`, plus 254 MB from two 128 KB `block.tar.gz` files that inflate
to sparse disk images. bleak scans 180 MB (betterleaks `scanned ~` log line versus bleak's).

**Conclusion.** The ported engine has to get about 3x faster on regex and decode work before
bleaks can tie. File walking, git and startup are worth 15-35% on top of that.

## Method and caveats

- Machine: Apple M1 Pro, 10 cores (8P+2E). Load stayed between 13 and 58 for the whole session
  (other jobs, a podman VM, `npm install`). It never fell below 4 in 50 minutes of waiting, so wall
  times were taken interleaved under load. Use the ratios; the absolute values are inflated. CPU
  figures (user/sys time, instructions retired) depend less on load.
- bleak 0.1.0 = `/tmp/bleak-rel-check/bleak-0.1.0-macos-arm64/bleak`. Instrumented builds came
  from an early snapshot of bleaks (still identical to bleak 0.1.0), copied to
  `/tmp/bleaks-perf/src` before the tree changed further.
- Tools, as cited below:
  - [bench] `tools/bench/bench.py`.
  - [time] `/usr/bin/time -l` through `/tmp/bleaks-perf/cpu.sh`, median of 3-5 runs.
  - [xctrace] Instruments Time Profiler, CPU samples of running threads only, summarised by
    `/tmp/bleaks-perf/xprof.py`.
  - [pprof] betterleaks' own `--diagnostics=cpu,rules` on the official binary. Its rule timings are
    wall time per call across 40 goroutines on 10 cores, so use them only as relative numbers.
  - [prof] `bleaks.prof.main`, single-threaded per-rule time, extended to take a config path and
    count rule input bytes.
  - [blstats] betterleaks built from the reference source with counters added to
    `scan/scanner.go` (`/tmp/bleaks-perf/bl-stats`, `BLSTATS=1`).
  - [rxbench]/[rxkind]/[zerobench] small Blood entries that call bleak's own `Detector`, regex and
    codec code on 100 KB inputs.
  - [re2bench] go-re2 (betterleaks' regex engine) on the same inputs.
  - [aho/codec] betterleaks' `internal/ahocorasick` and `internal/codec` on the same inputs.
  - [sys-loop] a throwaway C open/read/stat loop. It was deleted after the endpoint-protection
    warning; treat its numbers as indicative only and do not re-run it.
- After the warning, all throwaway micro-benchmark binaries were deleted. The aho/codec numbers
  came from an `init` hook in a build of the reference tree; that hook is deleted too.

## 1. Regex engine: bleak runs 200 of the 452 rules on the Pike VM

**Evidence.**
- [rxkind] Of the 452 betterleaks rules bleak accepts, 200 compile to the Pike VM. That includes
  all 128 "context" rules (`(?:new|create|make|init|configure|setup|async)…`, about 1.5 KB of
  pattern each) and `generic-api-key`. Another 134 get a flat DFA and 117 another DFA. The
  gitleaks config has 109 Pike rules out of 222, but most of those never run, and `generic-api-key`
  has a hand-made "core" fast path that the betterleaks version cannot use.
- [rxbench] against [re2bench], one rule over a 100 KB input (minified JS, TypeScript, Go), no
  matches:

  | rule | bleak `detect_rule` | go-re2 (betterleaks) | Go stdlib |
  |---|---|---|---|
  | linear/cursor/lob/sentry/woocommerce (context rules) | 8.4-10.0 ms | 0.29-0.31 ms | 15-20 ms |
  | github-legacy-oauth-client-secret | 4.0 ms | 0.30 ms | 6.3 ms |
  | generic-api-key (betterleaks form) | 0.57-3.2 ms | 0.29-0.40 ms | 13-17 ms |

  RE2's lazy DFA runs these at about 330 MB/s. bleak runs them at 10-25 MB/s, 13-33x slower.
- [prof] bleak with betterleaks rules, single-threaded, decode pass 1 only. Rule time is 2.8 s on
  npm-packages; the context rules alone take about 2.2 s (`linear-client-secret` 850 ms for 399
  runs). huge-minified: rules 1.88 s, of which `linear-client-secret` 1.06 s for 384 runs and
  `cursor-api-key` 0.36 s.

**Change.** Give every pattern a lazy (on-demand, cached, flushed when full) DFA for the search
step, as RE2 does, and run the Pike VM only inside the span the DFA found, to get captures. If the
DFA cache thrashes, fall back per pattern, not per input. This belongs in `pkg/regex`. If the
upstream change is slow to land, bleaks can carry a search-only lazy DFA built from the same parse
(the `Parsed` type is opaque today, so it needs a small accessor or a parser in bleaks). Also make
the 2 refused patterns compile (the class-mask limit).

**Gain (estimate).** On the context rules, a 10-30x faster search. Rule CPU was 60-75% of user time
with betterleaks rules, so a 10x engine alone takes bleak+betterleaks-rules from about 3x behind to
about 1.3-1.5x behind (kubernetes 2.3 s to about 1.0 s, npm 0.84 s to about 0.40 s). This is the
largest single item.

## 2. betterleaks runs far fewer rules, on far less text: keyword windows and guards

**Evidence.**
- [blstats] What betterleaks' regexes actually see, all decode passes included:

  | corpus | fragment bytes | keyword hits | rule dispatches | rejected by guards | rule runs | regex input |
  |---|---|---|---|---|---|---|
  | many-tiny | 51 MB | 500,000 | 1,000,000 | 1,000,000 | **0** | **0** |
  | huge-minified | 50 MB | 127,137 | 65,462 | 38,760 | 3,682 | 29.7 MB |
  | npm-packages | 71 MB | 258,949 | 109,379 | 73,131 | 5,001 | 26.6 MB |
  | vscode | 151 MB | 488,923 | 289,699 | 175,287 | 10,506 | 36.6 MB |
  | kubernetes | 479 MB | 1,128,416 | 698,993 | 470,088 | 30,688 | 65.0 MB |

- [prof] bleak engine with betterleaks rules, pass 1 only: huge 7,911 rule runs over 176 MB; npm
  16,860 over 262 MB; vscode 31,376 over 519 MB; kubernetes 102,031 over 1,057 MB. That is 2-3.3x
  more runs and 6-16x more regex input. bleak runs every selected rule over the whole fragment.
- many-tiny: every file says "no secrets here." bleak runs `generic-api-key` 50,000 times
  ([prof] 875 ms single-threaded with gitleaks rules, 999 ms with betterleaks rules) and the
  `pkcs12-file` path regex 50,000 times (120 ms). betterleaks rejects all 1,000,000 keyword
  dispatches in its assignment and context guards. [pprof]: only `pkcs12-file` ran, at 101 ns each,
  and 90% of its CPU is syscalls.
- How betterleaks gets there (`scan/scanner.go:783-851`, `scan/rule.go`, `internal/regexspan`):
  1. **Assignment guard** (`scan/assignment_guard.go`): when the regex starts with a keyword
     literal followed by `[id]{0,n}[pad]{0,m}<operator>`, a hit is kept only if the bytes after it
     can reach the operator. 21 rules.
  2. **Context guard** (`scan/context_guard.go`): the regex is split at the keyword element in each
     top-level alternative (up to 24 branches). The syntax before the keyword is reversed and the
     syntax after it kept, each compiled to a small DFA (at most 1024 states, at most 512 bytes
     examined per hit, non-ASCII treated as accept). A hit survives only if the text before it can
     end the prefix and the text after it can continue the match. 253 rules, 275 DFAs, 16,184
     states in total. This is how the 128 big context regexes are handled: they almost never run.
  3. **Windows** (`internal/regexspan/plan.go`): for each branch, a byte bound or a newline bound
     before and after the keyword, from the regex syntax (for example `{0,8}` lines). Windows from
     all accepted hits are merged per rule and the regex runs only inside them. 436 rules have a
     plan: 267 byte-bounded, 169 line-bounded. More than 256 windows falls back to the whole
     fragment.
  4. **Required literals and bytes**: mandatory exact literals (224 rules), case-folded literals
     (51) and punctuation bytes (104) are checked with `IndexByte`/`Contains` before the regex runs,
     per window. **Literal guard**: for rules with no keyword plan, an exact literal plus guard DFAs
     produce the windows (9 rules).
  5. **Path suffixes** for path rules (7 rules), and path-only rules run on the first fragment only
     (`fs.first_fragment`).
  6. Candidate rules are a bitmap in specificity order, with per-worker scratch from a
     `sync.Pool`. Nothing is allocated per fragment.
  ([blstats] plan counts, from `snapshotRules` on the default config.)

**Change.** Port guards, windows and required literals. They are necessary conditions, so a missing
analysis is only slower, never wrong. The cheapest exact route: generate the plans at build time
with the reference's own Go analysis (`regexspan.Compile`, `inferAssignmentGuard`,
`inferContextGuard`, `compileGuardDFA`, `RequiredLiterals`), and emit them as a Blood table the way
`config/precompiled.blood` holds the regexes. Then bleaks matches betterleaks exactly. Custom configs
fall back to keyword-only selection until bleaks has its own regex-syntax analysis. Keep the
"specificity order" bitmap and per-worker scratch.

**Gain (estimate).** Rule runs drop 2-3x, regex input 6-16x, and many-tiny drops to zero regex runs.
Combined with item 1, rule CPU should drop below betterleaks' (betterleaks spends about 0.2 s CPU on
regexes on kubernetes: 65 MB at about 330 MB/s). Wall upper bound on many-tiny with gitleaks rules
and `generic-api-key` removed entirely ([bench]): 981 ms to 920 ms (-6%). The rest of many-tiny is
I/O (item 4).

## 3. Decoding costs more than all rules except the generic one

**Evidence.**
- [prof] decode pass 1, single-threaded, gitleaks walk: kubernetes 1,014 ms, vscode 772 ms, npm
  501 ms, huge-minified 428 ms, many-tiny 239 ms.
- [zerobench] against [aho/codec], pass-1 decode throughput on 100 KB:

  | input | bleak | betterleaks |
  |---|---|---|
  | TypeScript | 173 MB/s | 1,277 MB/s |
  | minified JS | 92 MB/s | 1,152 MB/s |
  | Go | n/a | 1,754 MB/s |
  | NUL bytes | 630 MB/s | 9,822 MB/s |

- [bench] huge-minified: bleak 202 ms, with `--max-decode-depth 0` 135 ms. Decoding is 33% of the
  wall time.
- [xctrace] bleak on 8x huge-minified, 7,783 CPU samples:
  - `Decoder.decode` 57% inclusive; `scan_encodings` 28% (`is_b64_byte`/`is_hex_byte` byte by
    byte).
  - `_platform_memmove` 17%. 890 of those samples come from `Decoder.decode` itself:
    `slice_text` copies each piece, `push` copies it again, and `(data.clone(), segments)` copies
    the whole fragment even when nothing decodes.
  - About 4% retaining `UnicodePatterns`/`Matcher`: `let patterns = d.unicode ?? UnicodePatterns {}`
    clones four compiled regexes for each encoding match (`codec/codec.blood:132`).
  - `Decoder.new()` runs for every fragment, so the unicode patterns compile again for each
    fragment that has one.
- betterleaks (`internal/codec/encodings.go:175-451`):
  - It looks at every 16th byte, because a Base64 candidate needs 16 bytes; a non-Base64 byte
    there skips 16.
  - It finds `%`, `\` and `U+` with `IndexByte`.
  - It rejects impossible Base64 (`possibleBase64Prefix`) before allocating.
  - Pass 2 and later rescan only the lines that changed (`appendEncodingMatchesAfterPass`).
  - Segments point to their predecessors; bleak clones the predecessor vector for each segment
    (`codec/codec.blood:153-161`).
  - Rules on decoded passes skip windows that do not overlap a decoded segment (`skipUnchanged`,
    `scan/scanner.go:1205`).

**Change.** Port the betterleaks scanner (16-byte skip, `IndexByte` markers, early Base64
rejection). Build the decoded text once into a reused buffer and return a borrow when nothing
decoded. Keep one `Decoder` per worker, with unicode patterns compiled once and borrowed, never
cloned. Port dirty-line rescans and the skip-unchanged-windows rule for passes 2 and later. Share
predecessors instead of cloning them.

**Gain (estimate).** Decode CPU drops 7-15x. huge-minified wall -55 to -65 ms (of 202). On the other
corpora decode is about a quarter of detection CPU, so wall -10 to -20% after items 1-2.

## 4. Files: the walk is serial and stats every file

**Evidence.**
- Instrumented bleak ([time] stderr timers in `/tmp/bleaks-perf/src/cli/run.blood`):
  - many-tiny: walk 250-265 ms, then scan 576 ms, one after the other.
  - npm-packages: walk 48-51 ms.
  - [walkbench, deleted] kubernetes: walk 270-300 ms.
- [walkbench, deleted] many-tiny, single thread:
  - current walk 255 ms;
  - with the directory entry's kind instead of `lstat` on every path, 86 ms;
  - without the path-allowlist regex as well, 27 ms (the allowlist costs 1.15 µs per path).
- bleak does `lstat` (walk) + `open` + `fstat` + `read` + `read`(EOF) + `close` for every file
  (`std.os.read_file_bytes`). betterleaks uses `fastwalk`, which reads directories in parallel and
  takes the file type from dirents with no `lstat` (`sources/filesystem/files.go:46-155`). It
  streams paths to GOMAXPROCS readers while the walk is still running.
- I/O is the floor on many-tiny on this machine:
  - [time] sys time is 3.5 s for betterleaks and 3.7 s for bleak.
  - [pprof] 90% of betterleaks' CPU is `syscall.rawsyscalln` (open 23%, close 16%, archive probe
    read 20%).
  - [sys-loop, indicative] 50,000 opens and reads take about 520 ms with 8+ threads; adding `lstat`
    makes it about 600 ms.
  - betterleaks finishes in 583-640 ms, so it sits near that floor.
- User CPU on many-tiny [time]: betterleaks 0.65 s, bleak 1.70 s (`generic-api-key`, decode,
  `pkcs12-file` path regex; see items 2, 3 and 7).
- Experiment: a walk and scan fused into one level-by-level parallel recursion. Each directory task
  lists its directory and scans its files with nested `par_map_dynamic`, with no `lstat` for
  regular files (`/tmp/bleaks-perf/src/cli/run.blood`, `scan_tree`). Findings are identical on
  many-tiny, npm, vscode and kubernetes. [bench]:

  | corpus | betterleaks | bleak | fused walk | change |
  |---|---|---|---|---|
  | many-tiny | 640 ms | 981 ms | **656 ms** | -33% |
  | npm-packages | 239 ms | 265 ms | **225 ms** | -15% |
  | vscode | 451 ms | 432 ms | **329 ms** | -24% |
  | kubernetes | 771 ms | 863 ms | **649 ms** | -25% |

  A recursive closure inside `par_map_dynamic` is refused by the compiler (`unsupported link:
  bad_callback`), hence the level-by-level form.

**Change.**
- Walk and scan concurrently, using `DirEntry.kind`; `lstat`/`stat` only for symlinks or when
  `--max-target-megabytes` is set (betterleaks does the same).
- Evaluate betterleaks' path prefilter (24 regexes in `config/betterleaks.toml:21-47`) cheaply:
  suffix and literal checks first, one combined automaton second.
- For small files, read into a reused per-worker buffer. Skip the EOF `read` when the first read
  returned less than the buffer.
- A work-stealing queue of directories (not levels) avoids the per-level barrier on deep trees.

**Gain.** Measured -15 to -33% wall with bleak's current detector. On many-tiny it reaches parity
with betterleaks; items 2, 3 and 7 remove the remaining 1 s of CPU.

## 5. Big files: a serial prefix before any parallel work

**Evidence.**
- [readbench, deleted] huge-minified, 50 MB:
  - `Fs.read` 5-7 ms.
  - `fragments_from_bytes` 66-73 ms, all of it before the first fragment is scanned, and serial.
    55 ms of that is `chunk_ranges`: it simulates `bufio` by walking the 25 KB peek byte by byte
    for every chunk, and minified code never has the blank line that would stop the peek.
  - For comparison: counting newlines over 50 MB takes 8 ms, and UTF-8 validation with a copy
    takes 2 ms.
- [xctrace] `chunk_ranges` is 6.8% of all CPU on huge-minified.
- Scaling [instrumented bleak, `BLOOD_THREADS`]: 1 thread 842 ms, 4 threads 350 ms, 8 threads
  201 ms, 10 threads 185 ms. That is 4.5x on 10 threads, consistent with about 110 ms of serial
  work.
- RSS [time]: bleak 155 MB, betterleaks 69 MB. bleak holds the whole file, a sanitized copy and
  the decoded copies.
- betterleaks reads 100 KB chunks into pooled 125 KB buffers and hands each chunk to a worker
  before reading the next. Detection starts after the first 100 KB (`sources/internal/stream`,
  `scan/scanner.go:550-622`).

**Change.** Find chunk boundaries with a vectorized search for `\n`. The state only changes at `\n`
and at the first non-space byte after one; compute the `bufio` refills arithmetically. Dispatch each
fragment as soon as its range is known; parallel newline counts plus a prefix sum give the start
lines. Borrow fragment text from the file buffer and copy only when the UTF-8 is invalid.

**Gain (estimate).** huge-minified -60 to -70 ms wall. With item 3, 202 ms to about 75-90 ms,
against 145 ms for betterleaks.

## 6. Git: bleak waits on `git log -p`; betterleaks diffs in process on every core

**Evidence.**
- [bench] gitleaks-history (1,341 commits, 25 MB of patch):
  - betterleaks 528 ms, bleak 472 ms.
  - `git log -p -U0 --full-history --all --diff-filter=tuxdb` alone: 418 ms, single-threaded.
  - bleak is bound by git.
- [time] CPU: betterleaks 2.13 s user over its workers (own object reader, Myers diff, patch LRU
  for identical blob pairs: `sources/gogit/source.go:287-345`, `cache.go`); bleak 0.69 s, git
  included.
- [xctrace] bleak's own process: 365 ms of CPU.
  - 193 ms is `GitScan.next` on the main thread: line splitting and parsing.
  - 39 ms of that is `take_line` memmoving the rest of the 64 KB buffer for every line, through
    `Bytes.consume` (`sources/gitdiff.blood:151-169`). That is quadratic in the buffer size.
  - `Cur.line` clones each line on every access.
  - The main loop parses until it has 256 fragments, then blocks on `scan_fragments` (`cli/run.blood:302-342`),
    so parsing and detection never overlap.
- Experiment, git only (not bleak): `git rev-list --all --full-history` split round-robin into 8
  lists, each fed to `git diff-tree --stdin -p -U0 -r --root --diff-filter=tuxdb --pretty=medium`.
  The 8 processes finish in 0.18-0.20 s, against 0.43-0.44 s for one `diff-tree` and 0.42 s for
  `git log -p`, with the same output size (25.5 MB, within 7 bytes). Contiguous splits were slower (0.22-0.24 s) because of
  imbalance.

**Change.**
- Producers: N `git diff-tree --stdin` processes over a round-robin split of `rev-list`. Merges are
  skipped as `git log -p` skips them; check that the commit selection still matches SPEC's git
  section (betterleaks diffs each commit against its first parent). Run one parser per stream on its
  own worker.
- Hand fragments to detection through a channel instead of 256-fragment batches.
- Fix `take_line`: keep a read offset and compact once per refill. Stop cloning lines.
- Do not pull in-process diffing into bleaks: betterleaks needs 3x more CPU to do the same work.

**Gain (estimate).** 472 ms to about 220-260 ms, set by git's parallel diff time plus parsing split
N ways. That is about 2x faster than betterleaks.

## 7. Startup and fixed costs

**Evidence.**
- [time] empty directory: betterleaks 40 ms (0.09 s user); bleak with gitleaks rules 10 ms (thanks
  to `config/precompiled.blood`); bleak with betterleaks rules 80 ms.
- [rxkind] compiling the 452 betterleaks regexes at run time takes 72 ms. That is half of
  betterleaks' entire huge-minified run.
- betterleaks compiles regexes lazily, on a rule's first candidate (`regexp/regexp.go`,
  `sync.Once`), and builds guard DFAs lazily too.
- [prof] path-only `pkcs12-file`: bleak runs its path regex on every fragment, 120-130 ms CPU per
  corpus single-threaded (2.4 µs each). betterleaks checks path suffixes first and runs path-only
  rules only on a file's first fragment ([pprof]: 101 ns).

**Change.**
- Extend the build-time regex table to the betterleaks default config.
- Check whether the compiler can const-evaluate the 1.5 KB context patterns at all. If it cannot,
  compile lazily on first use with a once-cell per rule, so rules that never get a candidate cost
  nothing.
- Path suffix literals before path regexes; path-only rules on the first fragment only.

**Gain.** About -70 ms on every run once betterleaks rules are in (decisive on huge-minified and
small scans). Up to -130 ms CPU per corpus from path rules.

## 8. Binary data and archives (new workload in bleaks)

**Evidence.**
- [zerobench] against [aho/codec], keyword prefilter on 100 KB:

  | input | bleak | betterleaks |
  |---|---|---|
  | text | 1.25-1.31 GB/s | 1.26-1.52 GB/s |
  | NUL bytes | 1.31 GB/s | 3.52 GB/s |

  The prefilters are comparable on text. On sparse or binary data, betterleaks skips with a
  2-byte-pair table: 4 pairs checked per 8 bytes (`internal/ahocorasick/prefix.go`).
- [time] betterleaks inflates and scans one 128 KB `block.tar.gz` (127 MB expanded) in 80 ms,
  0.19 s user.
- bleak skips binary files and `.git`. bleaks must scan both, and expand archives (SPEC §2.2).

**Change.**
- Port the prefix-pair skip into `KeywordSet.scan`, sampled every 4 KB as betterleaks does.
- The decoder's 16-byte skip (item 3) covers the decode side.
- Measure Blood's gzip and tar inflate on zero runs before relying on them; unmeasured here.

**Gain (estimate).** Keyword scan on binary data 2.5x faster. Without these, kubernetes in bleaks
would pay for 254 MB more data than bleak scans today.

## 9. Smaller items

- PGO ([time], same source, `blood build --pgo`): 3-6% fewer instructions and cycles on
  huge-minified, npm-packages and vscode. Low priority; most std units stayed unprofiled.
- Output: at most 412 findings on these corpora. JSON writing and sorting do not show in any
  profile.
- Threads: betterleaks runs 4×GOMAXPROCS detection workers and inlines small fragments from
  concurrent sources (`inlineFragmentThreshold = 8192`, `scan/scanner.go:594`). bleaks' fused walk
  already scans small files on the walking task, which has the same effect.

## Ranked proposals

The estimates assume betterleaks rules and semantics; percentages are of that workload.

| # | change | evidence | expected gain |
|---|---|---|---|
| 1 | Lazy DFA search for the 200 Pike-VM rules; captures only inside the match | 8-10 ms against 0.3 ms per 100 KB; 60-75% of CPU | about 2x overall (3x behind becomes about 1.4x behind) |
| 2 | Keyword guards, windows and required literals, plans generated from the reference at build time | 2-3.3x fewer rule runs, 6-16x less regex input, 0 runs on many-tiny | a further 1.5-2x on rule-heavy corpora; removes most remaining rule CPU |
| 3 | Decoder port: 16-byte skip, no copies or clones, one decoder per worker, dirty-line rescans | 7-15x slower per byte; 33% of huge-minified wall | -55 to -65 ms on huge-minified, -10 to -20% elsewhere |
| 4 | Fused parallel walk and scan, no `lstat`, cheap path prefilter | measured -15 to -33% | -15 to -33% on directory scans |
| 5 | Streaming fragmenter with vectorized boundary search, borrowed text | 70 ms serial prefix; 4.5x scaling on 10 threads | -60 to -70 ms on huge-minified |
| 6 | Parallel `git diff-tree` producers, one parser per stream, channel to detection, linear `take_line` | `git log -p` 418 ms against 190 ms for 8 processes | git 472 ms to about 240 ms |
| 7 | Build-time or lazy regex compilation; path suffixes; path-only rules on the first fragment | 72 ms startup; 120-130 ms of path regex CPU | -70 ms on every run |
| 8 | Prefix-pair skip for binary data; check inflate speed | 1.3 against 3.5 GB/s on NUL bytes | needed for `.git`, binaries and archives |
| 9 | PGO | 3-6% fewer instructions | 3-5% |

Projection, items 1-7 together: 0.4-0.6x betterleaks wall time on npm, vscode and kubernetes;
about 0.6x on huge-minified; parity to slightly faster on many-tiny, which is I/O bound; about 0.5x
on git. Items 1 and 2 are the must-haves: without them bleaks stays 2-3x slower whatever else is
done.
