<p align="center">
  <img src="assets/banner.svg" alt="bleaks: betterleaks, ported to Blood" width="540">
</p>

<p align="center">
  <a href="../../releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/ricardo-devis-agullo/bleaks?color=1279d6"></a>
  <a href="../../actions/workflows/ci.yml"><img alt="CI" src="https://github.com/ricardo-devis-agullo/bleaks/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-003a7d"></a>
</p>

# bleaks

bleaks is a port of [betterleaks](https://github.com/betterleaks/betterleaks) 2.0.3, the
successor of gitleaks by the same author, to the [Blood](https://github.com/anomalyco/blood)
programming language. It finds secrets (API keys, tokens, private keys, passwords) in
directories, files, archives, standard input and git history.

For local scans it aims to behave exactly like betterleaks 2.0.3: the same 506 default rules,
the same findings, the same JSON and JSONL reports (fields, encodings and the `scan` block), the
same terminal output, command line, configuration, ignore files and exit codes. Its git source
reads the repository's objects itself and computes betterleaks' own diffs, so history findings
match too. It is faster than betterleaks on every workload measured; see [Benchmarks](#benchmarks).

bleaks is not affiliated with the betterleaks or gitleaks projects. All credit for the rules and
the detection design goes to them and their contributors. Its sibling
[bleak](https://github.com/ricardo-devis-agullo/bleak) does the same for gitleaks 8.30.1.

> **Status:** early (0.x). Blood itself is pre-alpha.
> Compare bleaks with betterleaks on your own inputs before relying on it.

## Install

Download a binary for your platform from the [releases](../../releases) page and check it
against `SHA256SUMS.txt`:

| Platform | Archive |
|---|---|
| Linux x86-64 (x86-64-v3, AVX2) | `bleaks-<version>-linux-x64.tar.gz` |
| Linux arm64 (Armv8.2 with dot product) | `bleaks-<version>-linux-arm64.tar.gz` |
| macOS Apple silicon | `bleaks-<version>-macos-arm64.tar.gz` |
| Windows x86-64 | `bleaks-<version>-windows-x64.zip` |

```sh
tar -xzf bleaks-0.1.0-linux-x64.tar.gz
./bleaks-0.1.0-linux-x64/bleaks version
```

On macOS, a downloaded binary may need `xattr -d com.apple.quarantine bleaks` before it runs.

## Use

bleaks takes betterleaks' commands and flags:

```sh
bleaks .                                   # a bare path is scanned as a filesystem target
bleaks fs src docs -o report.json          # JSON report (.jsonl for JSONL; - for stdout)
bleaks git . --revision v1.0..HEAD         # scan history (default: HEAD and every non-note ref)
cat file.txt | bleaks stdin --set-attr path=file.txt
bleaks fs . --redact --confidence high --jsonl
bleaks fs . -c my-rules.toml               # or BETTERLEAKS_CONFIG / BETTERLEAKS_CONFIG_TOML
bleaks config show ids                     # also: config check, show, path, hash
echo -n "$SECRET" | bleaks fingerprint     # an --ignore-file entry for a value
```

- Scan flags: `-j`, `--max-decode-depth` (5), `--max-archive-depth` (8),
  `--max-target-megabytes`, `--follow-symlinks`, `--disable-rule`/`-dr`, `--isolate-rule`/`-ir`,
  `--ignore-file` (value fingerprints, never auto-loaded), `--hmac-key`, `--allow-signature`,
  `--no-allow-signatures`, `--confidence`, `--redact[=P]`, `--match-context`, `-o`, `--jsonl`,
  `-s`, `--no-banner`, `--exit-code` (1).
- git: `--revision`, `--commit-list-file`, `--since`, `--until`, `--author`, `--committer`,
  `--max-commits`, `--git-max-blob-mib`, `--include`/`--exclude` (`history`, `merges`,
  `commit-messages`), `--platform`.
- Configuration: `--config`, `BETTERLEAKS_CONFIG`, `BETTERLEAKS_CONFIG_TOML`, then the embedded
  default. A config file in the target is never loaded.
- Exit codes: 0 no findings, `--exit-code` with findings, 1 for an incomplete scan or a setup
  error, 126 for an unknown flag, 80 for other usage errors.

`bleaks --help` and `bleaks <command> --help` list every flag. `bleaks version` prints bleaks'
own version; reports carry `"betterleaks_version": "2.0.3"`.

## Not supported

| Feature | Why |
|---|---|
| Credential validation, analysis and revocation (`-v`, `-a`, `--status`, `validate`, `analyze`, `revoke`) | They call provider APIs over the network, and Blood's TLS is pre-alpha and unaudited. |
| Remote sources (`url`, `github`, `gitlab`, `huggingface`, `s3`, `container`, git URLs) | Same: they need network access and TLS. Clone or download first, then scan locally. |
| The `redact` command | Not ported yet. The `--redact` scan flag works. |
| `stdin --git-diff` | Not ported yet. |
| git resources `notes`, `tag-messages`, `reflogs`, `objects`, `unreachable-objects` | Not ported yet; `history`, `merges` and `commit-messages` work. |
| `^{/regex}` revision suffixes | Not ported yet; other revision syntax works. |
| RAR archives, Brotli and MinLZ streams, 7z archives with BCJ2 or PPMd coders | No decoder in bleaks yet. bleaks skips them with a warning; betterleaks scans their contents. |
| `--regex-engine=stdlib` | Accepted, but matching always has RE2 semantics (betterleaks' default). |

Findings are written in a different (also nondeterministic) order; compare reports sorted. Help
text omits the unsupported commands and flags, and the banner and `version` say bleaks. If you
find any other difference, please [open an issue](../../issues) with a minimal input.

## Need gitleaks compatibility?

bleaks follows betterleaks, which dropped several gitleaks features. If you rely on them, use
[bleak](https://github.com/ricardo-devis-agullo/bleak), the Blood port of gitleaks 8.30.1:

- `.gitleaks.toml` in the scanned directory, with gitleaks' allowlists and `[extend]`.
- `.gitleaksignore` fingerprints, loaded automatically.
- Baselines (`--baseline-path`).
- JSON, CSV, SARIF and JUnit reports.
- gitleaks' command line (`dir`, `git --log-opts`, `stdin`, `-f`/`-r`) and its 222 default rules.

## Benchmarks

bleaks against the official betterleaks 2.0.3 release (linux x64), same input, same flags,
default settings (decode depth 5, archive depth 8, all cores). Findings are identical for every
row (22/22 corpus cases and 64/64 betterleaks fixtures, exit codes included), so both tools do
the same work. Medians of 10 interleaved runs, warm cache, on a 6-core Intel i5-9600K running Linux.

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

Startup (`fs` on an empty directory): betterleaks 41.6 ms, bleaks 9.9 ms. See
[BENCHMARKS.md](BENCHMARKS.md) for the machine, the method, the corpora and where the speed comes
from. macOS and Windows have not been measured.

## Platforms

Linux x86-64 is where bleaks is developed, tested against betterleaks and benchmarked. CI builds
and tests every commit on Linux (x86-64 and arm64), macOS (Apple silicon) and Windows (x86-64),
and runs a smoke scan with each binary.

## Build from source

bleaks is a Blood workspace: the root package plus `pkg/expr` (the Expr interpreter for filters),
`pkg/tok` (the cl100k tokenizer) and `pkg/regex` (the regex engine with a lazy DFA). Install
Blood (the toolchain pinned in `workspace.blood`) and Clang 16 or newer, then:

```sh
blood pkg fetch
blood test --skip-tag corpora
blood build bleaks.main -o bleaks
```

The first build takes a few minutes: the default rules' regular expressions are compiled at
build time, which keeps startup to a few milliseconds. [AGENTS.md](AGENTS.md) explains how to
check parity with betterleaks (`tools/parity`), regenerate the tables generated from betterleaks,
and measure; [docs/SPEC.md](docs/SPEC.md) is the betterleaks behaviour bleaks reproduces and
[docs/PERF.md](docs/PERF.md) the performance notes.

## Contributing

Issues are welcome. This repository does not accept pull requests; see
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT, like betterleaks and gitleaks. See [LICENSE](LICENSE) and
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) for the works bleaks ports or embeds.
