# betterleaks v2.0.3 local scanning semantics

This document specifies what betterleaks v2.0.3 (tag `v2.0.3`, commit `bc75d2b`) does when it scans
local input (`filesystem`/`fs`, `git` on a local repository, `stdin`, and a bare path argument),
so that a port produces the same findings and the same JSON report. Validation, analysis,
revocation and remote sources (GitHub, GitLab, S3, URL, container, Hugging Face) are out of scope.

## 0. Conventions

- Citations are `path:line` relative to the root of betterleaks v2.0.3 (tag v2.0.3, commit bc75d2b).
- Each statement is one of:
  - **(R)**: read in the source at the cited lines.
  - **(O)**: observed by running the betterleaks 2.0.3 release binary on inputs under `/tmp`.
  - **(I)**: inferred, either from reading code that is not cited line by line or from library
    behaviour (Go stdlib, go-re2, expr-lang, mholt/archives). Treat (I) items as the first places
    to check against the oracle.
- **Δgl** marks a difference from gitleaks 8.30.1, which is what bleak (and so far bleaks)
  implements. §9 collects all of them.
- "Byte" means a UTF-8 code unit. Every offset, column, length and slice in betterleaks is in
  bytes unless this document says otherwise.
- The reference regex engine is RE2 through `github.com/betterleaks/go-re2 v1.13.1-betterleaks.1`
  (`go.mod:72`). The Expr engine is `github.com/expr-lang/expr v1.17.8` (`go.mod:12`). The binary
  is built with Go 1.26 (`go.mod:3`).

**Parity target.** Findings must be equal as multisets of (path, start line, start column, rule
id, secret). Report order is not deterministic in betterleaks (§3.14), so compare sorted. The JSON
report must have the same fields and encodings (§6).

**Design note for porters.** The scanner (`scan/`) contains many speed-ups: keyword guards,
search windows, required-literal checks, span-only fast paths, line/block indexes, owned buffers
and inline dispatch. The code says they never change results (`internal/regexspan/plan.go:1-3,
31-33`, `scan/context_guard.go:14-17`, `scan/assignment_guard.go:9-11`). This spec describes the
*semantic model* those speed-ups are meant to preserve. §3.4.3 lists the places where they could
diverge in theory.

---

## 1. Configuration

### 1.1 TOML schema (R)

The decoder is `go-toml/v2` with `DisallowUnknownFields()` (`config/config.go:133-148`). An
unknown key anywhere (top level, `[extend]`, `[[rules]]`, `components` entries, `[[rules.tests]]`)
is an error:
`unknown configuration fields: <dotted.key> (line L, column C)[, ...]: <toml error>`,
prefixed with `config "<path>": ` when the config came from a file. A type mismatch is also an
error.

Top level (`config/config.go:34-57, 88-92`):

| Key | Type | Default | Meaning |
|---|---|---|---|
| `title` | string | `""` | Not hashed. |
| `description` | string | `""` | Not hashed. |
| `minVersion` | string | `""` | Semver lower bound, §1.3. |
| `prefilter` | string (Expr) | `""` | Global source prefilter. `true` skips the input (§3.2, §8). |
| `filter` | string (Expr) | `""` | Global finding filter. `true` discards the finding (§3.6). |
| `[extend]` | table | absent | §1.4. |
| `[[rules]]` | array of tables | `[]` | Rules. |

`[extend]` (`config/config.go:88-92`): `path` (string), `useDefault` (bool), `disabledRules`
(string array).

`[[rules]]` (`config/rule.go:14-79`):

| Key | Type | Default | Meaning |
|---|---|---|---|
| `id` | string | required | Unique, non-blank. |
| `description` | string | `""` | Reported. |
| `regex` | string (Go RE2 syntax) | `""` | Empty means a path-only rule. |
| `path` | string (Go RE2 syntax) | `""` | Fragment path must match (§3.5). |
| `valueGroup` | int | `0` | Capture group used as the secret (§3.6.2). |
| `keywords` | string array | `[]` | Lowercased on load (§1.2). Keyword gate (§3.3). |
| `tags` | string array | `[]` | Reported. |
| `specificity` | int | `0` | Precedence for overlap suppression (§3.9). |
| `confidence` | string | `""` | `low`, `medium` or `high` (§3.12). |
| `components` | array of inline tables | `[]` | §3.8. |
| `skipReport` | bool | `false` | The rule is a component only and never runs or reports on its own. |
| `validate`, `analyze`, `revoke` | string (Expr) | `""` | Provider programs. Out of scope, but hashed and validated. |
| `filter` | string (Expr) | `""` | Per-rule finding filter. `true` discards. |
| `[[rules.tests]]` | array | `[]` | Fixtures run only by `config check`. Not hashed. |

Component entries (`config/rule.go:103-109`): `id` (string), `optional` (bool, default false),
`within` (string, `--match-context` grammar §6.5, default `""` meaning anywhere in the fragment).

Rule tests (`config/rule.go:83-100`): `name`, `mode` (`""`, `finding`, `match`), `input`,
`attributes` (string map), `expect` (required array of `{rule?, secret, captures?, componentSets?}`).

**Δgl**: gitleaks has `[allowlist]`/`[[allowlists]]`, `[[rules.allowlists]]`, `entropy`,
`secretGroup`, `[[rules.required]]` with `withinLines`/`withinColumns`, `[extend]`, and ignores
unknown keys (viper). betterleaks has none of the allowlist, entropy or required keys. It replaces
them with Expr `prefilter`/`filter`, `components`, `valueGroup`, `confidence`, `specificity`,
`skipReport`, provider expressions and `minVersion`, and rejects unknown keys.

### 1.2 Normalization after decoding (R)

`parseTOML` (`config/config.go:105-131`):
- A nil `rules` becomes `[]`.
- For each rule, nil `keywords` becomes `[]`, then **every keyword is lowercased with
  `strings.ToLower`** (Unicode lowercasing). Nil `tags` becomes `[]`.
- Values are not trimmed. A keyword `" Foo"` becomes `" foo"`.

### 1.3 Validation (R)

Validation runs for files and env TOML (`ParseTOML` calls `Validate`, `config/config.go:94-103`),
and again for every config when the scanner is built (`scan/scanner.go:1023-1033` through
`RuleHashesFunc`). `config.Default()` skips the first validation (`config/config.go:162-167`), but
scanner construction still validates it.

Per rule, in this order. The first error wins, and rules are reported in config order
(`config/rule.go:119-191`, `config/config.go:341-391`):
1. `strings.TrimSpace(id) == ""` → `rule |id| is missing or empty[, description: …][, regex: …][, path: …]`.
2. `regex == "" && path == ""` → `<id>: both |regex| and |path| are empty, this rule will have no effect`.
3. `confidence` not empty and not exactly `low|medium|high` → error. The value is case-sensitive here.
4. `path`, then `regex`, parsed with Go `regexp/syntax` Perl flags. Syntax error → error (`config/rule.go:196-212`).
5. `valueGroup < 0` → error. `regex == "" && valueGroup != 0` → error. `valueGroup > MaxCap(regex)` → error.
6. Non-blank `analyze` with blank `validate` → error.
7. Path-only rule (no `regex`) with components or any provider expression → error.
8. For each component: blank id → error. A self reference → error. A duplicate id → error.
   An invalid `within` (`contextwindow.Parse`) → error.
9. Tests: names must be non-empty and unique, `expect` is required, `mode` must be `""`, `finding`
   or `match` (`match` needs `skipReport` and no components), and expected rule and component ids
   must belong to the rule (`config/rule.go:214-254`).

Config level (`config/config.go:363-390`): duplicate rule ids are an error. Each component id must
exist, must not have components of its own, and must not be a path-only rule.

`minVersion` (`config/config.go:169-194`): empty means no check. Otherwise it is parsed with
hashicorp `go-version` `NewSemver` (an invalid value is an error). Loading fails if the running
version (`2.0.3`) is less than it. Dev builds skip the check. This runs for each config in an
extend chain (`config/config.go:394`).

Filters are compiled when the scanner is built (`scan/filter.go:7-27`) and the prefilter when
sources are prepared (`cmd/root.go:501-514`). A compile error is fatal:
`compiling global filter: …`, `compiling rule <id> filter: …`, `unable to compile source prefilter: …`.

### 1.4 Extend (R)

`rawConfig.resolve` / `merge` (`config/config.go:393-497`):
- Duplicate ids inside one config are an error, even for rules an extension would replace (`:397-404`).
- Setting both `extend.path` and `extend.useDefault` is an error (`:405-407`).
- Maximum depth is 2: the top config is depth 0, and a base at depth ≥ 2 that tries to extend
  again is an error `config extension exceeds maximum depth of 2` (`:31, 412-414`).
- `useDefault` loads the embedded default. `path` is read with `os.ReadFile(path)`, **relative to
  the process CWD, not to the extending file** (`:416-427`). The base is decoded, then resolved
  recursively at depth+1.
- Merge (`:440-486`): each id in `disabledRules` that is missing from the base logs a warning.
  Base rules whose id is disabled are dropped. A base rule whose id also exists in the current
  config is **replaced entirely** by the current rule, with no field-by-field merge. Other base
  rules are appended. `disabledRules` applies to base rules only.
- Global expressions are OR-composed when both are non-empty:
  `"(\n" + TrimSpace(base) + "\n) || (\n" + TrimSpace(current) + "\n)"` (`:479-480, 488-497`).
- **After a merge, rules are sorted by id** (byte order, `sort.Slice`, `:483-485`). Without
  extend, file order is kept.
- `Path` of the resolved config is the top file's path. Title, description and minVersion come
  from the top config.

**Δgl**: gitleaks merges an overriding rule field by field with the base rule (regex, entropy,
keywords, allowlists…). betterleaks replaces it entirely.

### 1.5 The embedded default config (R)

`config/betterleaks.toml` is embedded with `//go:embed` (`config/config.go:25-29`). Facts (counted
with a TOML parser, (R)):
- 506 rules, already sorted by id. 505 have `regex` and `keywords`. 52 are `skipReport`
  component-only rules. 45 rules have `components`. 458 rules have a `filter`.
- `minVersion = "v2.0.0-rc.8"`.
- Confidence: 417 high, 86 medium, 3 low. Every rule sets one.
- Non-zero specificity: `generic-api-key` −100, `generic-password` −80, `generic-credential-uri`
  −70, `gitlab-incoming-mail-address-token` −50, `monday-api-token.1` +10.
- Non-zero valueGroup: `azure-app-configuration-connection-string` 3, `discord-webhook-url` 2,
  `generic-credential-uri` 4, `sonar-api-token` 2.
- Rules with both `path` and `regex`: `coveralls-repo-token-coveralls-yml`,
  `freemius-secret-key`, `hashicorp-tf-password`, `kubernetes-secret-yaml`,
  `nuget-config-password`, `nx-cloud-access-token-nx-json`. The one path-only rule is
  `pkcs12-file` (`path = '''(?i)(?:^|\/)[^\/]+\.p(?:12|fx)$'''`, no keywords).
- Component windows used: `""` (15), `5L` (21), `20L` (6), `10L` (4), `8L` (3), `30L` (2),
  `7L,200C` (1, optional).
- No rule has tests.
- Default global `prefilter` (`config/betterleaks.toml:21-47`):
  `matchesAny(attributes["path"], [ 22 regexes ])`. It skips images
  (`(?i)\.(?:bmp|gif|jpe?g|png|svg|tiff?)$`), fonts, `go.mod/go.sum/go.work(.sum)`, vendored Go
  modules, gradle/maven wrappers, `node_modules`, JS lockfiles, `bower_components`, minified
  vendor JS bundles, Python lockfiles, virtualenv and `site-packages`-style trees, `*.dist-info`,
  `vendor/bundle|ruby`, `verification-metadata.xml`, `Database.refactorlog` and any path
  containing `gitleaks.toml`. It does **not** skip `.git/` or binary files (§2.2).
- Default global `filter` (`config/betterleaks.toml:49-69`): `matchesAny(finding["secret"], […13
  regexes…]) || containsAny(finding["secret"], ["abcdefghijklmnopqrstuvwxyz",
  "014df517-39d1-4453-b7b3-9930c563627c"])`.

A port should embed the TOML byte for byte. The config hash (§1.8) depends on the exact
expression and regex strings.

### 1.6 Config discovery (R)

`resolveConfig` (`cmd/config.go:200-229`), first match wins:
1. A positional config path (only `config hash|check|show <path>`).
2. `--config/-c PATH` (global flag, `cmd/root.go:70`).
3. Env `BETTERLEAKS_CONFIG=PATH` (source label `env:BETTERLEAKS_CONFIG:<path>`).
4. Env `BETTERLEAKS_CONFIG_TOML=<content>` (label `env:BETTERLEAKS_CONFIG_TOML`, `Path=""`).
5. The embedded default (label `default`).

A config file in the scan target or the CWD is never loaded (`cmd/root.go:61-67`). **Δgl**:
gitleaks auto-loads `<target>/.gitleaks.toml` and uses the `GITLEAKS_CONFIG(_TOML)` env names.

When the config came from a file, its path is added to the prefilter's exact-path exclusions, so
the config file itself is never scanned (`cmd/root.go:501-504`, comparison rules in §2.2.4).

### 1.7 Rule selection flags (R)

`--disable-rule ID` (`-dr`) and `--isolate-rule ID` (`-ir`) are repeatable. `applyRuleSelection`
(`cmd/rule_flags.go:42-123`) runs on the resolved config before the scanner is built and the hash
is computed (`cmd/root.go:208-224`):
- An unknown id in either list is fatal.
- With isolation: keep the isolated rules minus the disabled ones. Then add, transitively, every
  component they reference that is not disabled, **forcing `skipReport = true` on components that
  were not themselves isolated**.
- Without isolation: keep every rule that is not disabled. Disabling a component that a kept rule
  references leaves a dangling reference, and validation then fails.
- Config order is preserved. Because `skipReport` is hashed, isolating a rule can change the config
  hash and rule hashes.

`-dr`/`-ir` are rewritten to `--disable-rule`/`--isolate-rule` before parsing, including the
`-dr=X` forms, up to a `--` argument (`cmd/rule_flags.go:13-40`).

### 1.8 Config hash and rule hash (R, verified (O))

`Config.Hash()` (`config/config.go:220-232`) is the lowercase hex SHA-256 of:

```
str(prefilter) str(filter) uvarint(len(rules)) rule(r) for each r in resolved order
```

`rule(r)` (`config/config.go:291-321`), in exactly this field order:

```
str(id) str(description) str(regex) str(path) varint(valueGroup)
strs(keywords) strs(tags) varint(specificity) str(confidence) str(filter)
byte(skipReport ? 1 : 0)
uvarint(len(components)) { str(c.id) str(c.within) byte(c.optional ? 1 : 0) }*
str(validate) str(analyze) str(revoke)
```

Here `str(s) = uvarint(len(s)) ++ bytes(s)` and `strs(l) = uvarint(len(l)) ++ str(each)`
(`:323-334`). `uvarint` is Go `binary.AppendUvarint` (LEB128). `varint` is
`binary.AppendVarint` (zig-zag, then LEB128). Keywords are hashed after lowercasing. Nil and
empty lists hash the same. Title, description, path, minVersion and tests are excluded.

The rule hash (`finding.rule_hash`, `config/config.go:278-286`) is SHA-256 of `rule(r)`
followed by `rule(componentRule)` for each component in declaration order. A component finding's
`rule_hash` is the component rule's own rule hash (`scan/scanner.go:1034-1036, 1649-1650`).

(O): the default config hashes to
`ffcfc54b042bbad8dd2e9022697c6432825590d72229a76c4c337235cd3c7b9e` and `github-pat` to
`f7391ef451e3d3fc18843cdc3b2d12c1a87e70fd3c49caa5f8e9c26fd9c54652`. Both values were
reproduced independently from the algorithm above.

---

## 2. Sources, fragments and attributes

### 2.1 Fragment model (R)

A fragment is `{Raw, StartLine (1-based, 0→1), StartColumnOffset (0-based byte offset of Raw[0]
on its source line), Attributes map}` (`sources/fragment.go:7-41`). Well-known attribute keys
(`sources/attribute.go:5-58`):

| Key | Set by | Value |
|---|---|---|
| `path` | fs, git, archive members, stdin `--set-attr path=` | Promoted to `location.path` and removed from attributes (`report/finding.go:442-450`). |
| `resource` | fs: `fs.content`. git patches: `git.patch_content`. | Not set for stdin. |
| `fs.first_fragment` | fs and archive members | `"true"` on the first chunk of a file, `"false"` after. Never reported (`report/finding.go:62-84`). |
| `fs.symlink` | fs with `--follow-symlinks` | The link path through which the file was found. |
| `git.sha`, `git.author_name`, `git.author_email`, `git.date` (author time, RFC3339 UTC), `git.message`, `git.committer_name`, `git.committer_email`, `git.committer_date` | git | `sources/gogit/source.go:358-365`. |
| `git.blob_sha` | git patches | Destination blob id (`sources/gogit/source.go:449`). |
| `git.remote_url`, `git.platform` | git, when the remote resolves to a web URL | §2.6.6. |
| `url` | git findings with a known platform | SCM link (`scan/scanner.go:1353-1359`, `scan/utils.go:22-144`). |
| `confidence` | any source (attribute) or `setConfidence` | Promoted to `finding.confidence` (`report/finding.go:417-421, 446-449`). |

The dispatcher drops a fragment with empty `Raw` and no `path` (`scan/scanner.go:563-566`).

### 2.2 Filesystem walking (R unless marked)

Entry: `runDirectory` (`cmd/directory.go:38-115`) and `filesystem.Files` (`sources/filesystem/files.go`).

1. **Targets.** Positional paths, default `["."]`. `removeNestedPaths` drops a target whose
   absolute path starts with another target's absolute path plus `/` (`cmd/directory.go:120-148`).
   Each remaining target is scanned in turn, and the summaries are added up.
2. **Path spelling (O).** The root fragment path is the target exactly as typed (`./t1/a.txt`,
   `t1//sub/../a.txt`). Descendants are `filepath.Clean(root) + "/" + relative`. Root `.` gives
   `./a.txt`, and `./t1` or `t1/` give `t1/a.txt` (`files.go:67-71, 141`). On Windows, fragment
   paths use forward slashes (`file.go:444-447`).
3. **Visit order** is concurrent (fastwalk). Order does not affect results.
4. **Prefilter on paths.** Every visited entry, directories included and the root included, is
   checked with attributes `{path: <walk path>}` only (`files.go:93-98`, `common.go:14-28`). If
   it is skipped, a directory is pruned (`SkipDir`) and a file is ignored. For a followed symlink,
   the resolved real path is also checked. The prefilter is the OR of:
   - exact-path exclusions, compared after `filepath.ToSlash(filepath.Clean(x))` on both sides,
     with no absolutization (`sources/prefilter/prefilter.go:27-52`). The exclusions are the
     config file path (§1.6) and the ignore file (`cmd/root.go:529-547`): its path as given,
     `filepath.Abs` of it, and, when the target is a directory containing it, its path relative
     to the target. A relative `-c c1.toml` excludes `./c1.toml` when scanning `.` but not
     `/abs/dir/c1.toml`;
   - the config `prefilter` Expr (§8). An evaluation error logs a warning and does **not** skip;
   - the report-output guard: the file named by `-o` (when not `-`) is skipped if it is the same
     file (absolute path equality or `os.SameFile`) (`cmd/findings_collector.go:225-284`).
5. **Symlinks** (`files.go:75-91, 130-154`): without `--follow-symlinks`, every symlink is
   ignored, **including a symlinked root target** ((O): `fs lnk` scans 0 bytes). With it, links
   are resolved with `EvalSymlinks`. The fragment path is the resolved real path, `fs.symlink`
   holds the link path, and directories are visited once (`IgnoreDuplicateDirs`). A symlinked
   root directory is walked under its link spelling ((O): `lnkd/a.txt`).
6. **Only regular files** are read (`files.go:99-101`). No `.git` exclusion and **no binary-file
   detection** in fs mode ((O): `.git/config` and a NUL-laden file are scanned). **Δgl**:
   gitleaks skips `.git` directories and files whose first bytes match an h2non/filetype
   "application" signature.
7. **Size limit** `--max-target-megabytes N` (`cmd/directory.go:90`, `files.go:105-122`): when
   N > 0, files with `size > N*1_000_000` bytes are skipped with a warning, and **files of size 0
   are skipped**. With N = 0 (default), no stat happens and empty files go through the reader,
   which yields no fragment (§2.3). Either way, an empty file produces no findings, path-only
   rules included ((O): `empty.p12` gives no finding). **Δgl**: gitleaks also applies the limit
   to each fragment inside the detector (bleak `detect/detector.blood:165`).
8. **Errors.** An unreadable directory logs a warning and is skipped. A file that cannot be opened
   is skipped silently, with a warning for permission errors (`files.go:197-205`). A missing
   target makes `Lstat` fail: that is a source error, the scan becomes `incomplete`, and the exit
   code is 1 ((O)).
9. Every regular file goes through `File.fragments` with archive probing (§5), then chunking (§2.3).

### 2.3 Chunking (R; equivalence with gitleaks (I))

`sources/internal/stream/reader.go` with `boundary.go`. Constants: chunk read size
`BufferSize = 100_000` and peek budget `maxPeekSize = 25_000` (`internal/chunkpool/pool.go:8-14`,
`boundary.go:8`). Chunks **never overlap**.

Reader model: a Go `bufio.Reader` of default size 4096 wraps the content (`reader.go:24-31,
310-319`). Each step:

```
n, err = bufioReader.Read(buf[0:100000])
    // if the 4 KiB buffer is empty: one direct Read of the underlying stream (≤100000 bytes);
    // otherwise: only the bytes left in the 4 KiB buffer (< 4096)
if n == 0: yield the error unless it is EOF; stop
chunk = buf[:n]
if err == nil: chunk = readUntilSafeBoundary(chunk)   // may append ≤ 25000 bytes; may hit EOF
yield(chunk, startLine, startColumnOffset)
if EOF was seen (by Read or by the peek): stop
if chunk contains '\n': startLine += count('\n'); startColumnOffset = len(chunk) - lastIndex('\n') - 1
else: startColumnOffset += len(chunk)
```

`readUntilSafeBoundary(data, initialLen)` (`boundary.go:25-109`), whitespace = `' ' '\t' '\n' '\r'`:
1. If `data` ends in whitespace and the trailing whitespace run contains at least 2 `\n`, return
   `data` unchanged.
2. `nl = (last byte == '\n') ? 1 : 0`. Whitespace after a final newline does **not** seed `nl`.
3. Repeat while `appended < 25000`. When `nl == 0`, consume through the next `\n` and set
   `nl = 1`. When `nl == 1`, consume one byte: `\n` ends the chunk (included). A non-whitespace
   byte sets `nl = 0`. Other whitespace keeps `nl = 1`. Stop at EOF.
4. The result extends to the end of the first `\n[ \t\r]*\n` completed in the stream (the first
   `\n` may be the last byte of `data`), or by exactly 25000 bytes, or to EOF.

Peeks consume from the same 4 KiB `bufio` buffer, so the bytes left in that buffer after a peek
become the *next* chunk on their own (plus that chunk's own extension). This is the same chunking
as gitleaks' `File.fileFragments`, which bleak ports as `sources/chunks.blood:chunk_ranges` (I:
the code shapes match, and the byte-wise peek of gitleaks and the block peek with byte-precise
consumption of betterleaks leave the buffer in the same state).

Per source:
- **Regular files** (fs): underlying reads are full (`os.File` regular reads). A
  `fullReader`/256 KiB readahead swap after a full first read is only a syscall optimization
  (`reader.go:35-65, 177-188`). Before chunking, the archive probe may preload the first read
  (`ReadAtLeast(…, 512)`). For regular files that equals the normal first read (I). A probe that
  hits EOF yields the preloaded bytes as one chunk with no boundary search (`reader.go:80-95,
  124-145`). Results are the same.
- **Archive members and decompressed streams**: underlying reads come from the decompressor and
  may be short, so chunk boundaries depend on the decompressor's read sizes (I). This is a parity
  risk only for secrets that straddle a chunk boundary.
- **stdin**: the content goes through an `io.Pipe` (`cancellableStdin`, `cmd/stdin.go:55,
  77-91`) fed by `io.Copy` with Go's 32 KiB buffer. A direct read therefore returns **at most the
  rest of the current ≤ 32768-byte block**. With `< regular_file`, blocks are exactly 32768 bytes
  (I, consistent with (O): a 57761-byte multi-line match is found and a 57773-byte one is not,
  because 57768 = 32768 + 25000). Through a shell pipe, block sizes depend on the producer, so
  chunking is not deterministic. **Δgl**: gitleaks stdin reads `os.Stdin` directly (100000-byte
  reads).
- **git patches**: no chunking. One fragment per added block (§2.6.4).

Fragment attributes for fs (`sources/filesystem/file.go:442-520`): `{resource: "fs.content",
path, fs.first_fragment: "true"|"false"[, fs.symlink]}`. Caller attributes are copied over
`resource` (used by git archive members, §2.6.5), and `path` always wins.

### 2.4 stdin (R)

`stdin` (`cmd/stdin.go:17-119`) builds `sources.Reader{Content, Attributes, Prefilter}`
(`sources/reader.go:16-47`): every chunk gets a copy of the `--set-attr key=value` attributes
(repeatable, split at the first `=`; an empty key or a missing `=` is fatal). There is no path or
resource unless set. The prefilter receives those attributes, and the default prefilter sees an
empty path, so it never skips. With `--set-attr path=x.yml`, path-based rules and `location.path`
apply.

`--git-diff` (`sources/gitpatch/git_patch.go`): parses `git log -p`/`git diff` text. Each hunk's
consecutive `+` lines become one fragment with `StartLine` from the hunk's new range. Deleted and
binary files are skipped. Attributes: `path` (new name), `resource=git.patch_content`, and
`git.sha`, `git.message`, `git.date`, `git.author_name`, `git.author_email` from a `commit` header
when present, plus `--set-attr`. Colored patches and combined diffs (`diff --cc`) are errors.

### 2.5 bytes_scanned (R)

`BytesInspected` is the sum of `len(fragment.Raw)` over fragments handed to detection, after
prefilters (`scan/scanner.go:513, 596`). Decoded text is not counted.

### 2.6 git (local repository) (R unless marked)

`git [path]` (`cmd/git.go:22-113`) uses `sources/gogit.Source`, a read-only Git object reader.
**It never runs `git`** (`sources/gogit/source.go:1-4`). **Δgl**: gitleaks runs
`git log -p -U0 --full-history --all`, so hunks, renames and merges follow Git itself. betterleaks
computes its own diffs, and its boundaries can differ from Git's (`source.go:33-34`). A port that
shells out to `git` will not match exactly. For exact parity, port the algorithms below.

#### 2.6.1 Resource selection (`source.go:153-216`)
Default: history patches only. `--include`/`--exclude` take `history`, `merges`, `objects`,
`unreachable-objects`, `commit-messages`, `notes`, `tag-messages` and `reflogs`. A name in both
lists, `merges` without `history`, or an empty selection is an error.

#### 2.6.2 Commit set and walk (`history.go:59-…`, `source.go:287-356`)
- Roots: `--revision R` (or `A..B`: start at B and exclude everything reachable from A; an empty
  side means `HEAD`; `A...B` is rejected). Otherwise HEAD plus **every ref except `refs/notes/*`**.
  With `--commit-list-file`, only the listed commits are visited and parents are not walked.
- Walk: newest committer time first (ties by discovery sequence). Each commit is visited once.
- Filters: `--since`/`--until` (committer time, inclusive; a date-only `--until` covers the whole
  day, `cmd/git.go:120-143`), `--author`/`--committer` (Go regex over `Name <email>`), and
  `--max-commits` (counts selected commits, merges included).
- **Merge commits (more than one parent) are not diffed** unless `merges` is included. Each commit
  is diffed against its **first parent** only. A root commit is diffed against the empty tree.

#### 2.6.3 Tree changes (`tree.go:13-66`, `content.go:15-82`)
- Changed paths come from a recursive tree diff, then rename detection with go-git v5 semantics
  (`DetectRenames`, `RenameScore 50`, `RenameLimit 1000`, inexact renames allowed), and only when
  both additions and deletions exist. If scoring hits a limit, the changes stay unpaired.
- Deletions are skipped. An exact rename or a mode-only change (same blob id and same object kind)
  produces nothing.
- A file-kind change (`mode & 0170000` differs), a new file, or a **binary** predecessor emits the
  **whole destination content as one fragment at line 1**.
- **Binary** = a NUL byte in the first 8000 bytes (`limits.go:31`, `content.go:519`). A binary
  destination is never scanned as text. It is expanded only if it is an archive (§2.6.5).
- A submodule entry reads as `"Subproject commit <hash>\n"` (`content.go:503-505`).
- Blobs larger than `--git-max-blob-mib` (default 64 MiB) are skipped with a warning.

#### 2.6.4 Added-line extraction (`content.go:110-284`, `editscript.go`, `editfrontier.go`)
1. Remove the longest common prefix that ends at a line boundary. `base` = number of `\n` in that
   prefix. Remove the longest common suffix that starts a line in both versions
   (`content.go:376-411`).
2. Empty remaining destination → nothing. Empty remaining source → emit all of it at line
   `base+1`. If `oldLines + newLines + 2 > 1_000_000`, or both sides are exactly 1 line, emit all
   of it.
3. Tokenize lines (a line includes its `\n`) into ids. Classify each line as absent, matched or
   common (Git `xdl_cleanup_records` style, `content.go:445-466`): common when it occurs in the
   other version at least `limit` times, where `limit` doubles for every factor 4 of the line
   count, starting at 2 and capped at 1024, or when it is whitespace-only and present in the
   other version. Drop "common" lines that sit among absent lines (the ±100 window rule in
   `searchable`, `content.go:472-500`).
4. Run diffmatchpatch's `DiffMainRunes` on the kept line ids (half-match, Myers bisection,
   `cleanupMerge`), ported in `editscript.go`. When `depth² ≥ n1·n2/48` and `depth ≥ 128`, an
   LCS bit-parallel split (`wideSplit`) is used and finds the same middle snake. A timeout (1
   minute) emits the whole remaining destination.
5. Emit every maximal run of destination lines that is not an `editEqual` match, **including
   pruned lines inside the run**, as one fragment. `Raw` = those lines' bytes (with their `\n`),
   `StartLine = base + index + 1`, `StartColumnOffset = 0` (`content.go:261-283`).

#### 2.6.5 Archives in git (`content.go:522-539`)
For binary blobs only, when `--max-archive-depth > 0` and the blob could be a built-in archive
(magic bytes or name, `archive_probe.go:37-55`): members are expanded as in §5, with paths
`<repo path>!<member>` and the commit attributes (resource `git.patch_content`).

#### 2.6.6 Fragment attributes and links
Per changed path: the commit attributes (§2.1), `path`, `resource=git.patch_content` and
`git.blob_sha` (`source.go:401-452`). The prefilter sees all of them. The remote
(`metadata.go:198-222`): use `origin`, or the only remote, or the current branch's upstream
remote, and take its first URL. `scm.ResolveRemoteURL` (`scm/remote.go:20-49`) turns ssh and
scp-like URLs into `https://host/path`, drops credentials, query, fragment, a trailing `/` and
`.git`, and infers the platform from the host: github.com → `github`, gitlab.com → `gitlab`,
dev.azure.com/visualstudio.com → `azuredevops`, gitea.com/code.forgejo.org/codeberg.org → `gitea`,
bitbucket.org → `bitbucket`, otherwise `unknown`. When a web URL resolves, every fragment also gets
`git.remote_url` and `git.platform` (even `unknown`). With a known platform, each finding gets a
`url` link (`scan/utils.go:22-144`; GitHub: `<remote>/blob/<sha>/<path>[?plain=1 for .md/.ipynb]#L<start>[-L<end>]`,
and so on). `--platform` overrides the inference, and `none` disables links.

(O) example: two hunks in one commit to `x.pfx` give two `pkcs12-file` findings. A rename-only
commit gives none. JSON `git.message` is cut to its first line, with `...` appended when more
non-blank text follows (`report/finding.go:62-84`).

---

## 3. Detection

### 3.1 Scanner construction (R)

`scan.New` (`scan/scanner.go:227-354`):
- Allow markers default to `["betterleaks:allow", "gitleaks:allow"]` (`:231`).
- Ignore-fingerprint mode must match the key mode: HMAC entries need `--hmac-key`, and SHA-256
  entries are rejected when a key is set. A mismatch is fatal (`:240-247`; (O) message
  `SHA-256 ignore fingerprints cannot be used with a fingerprint key; regenerate them using the key`).
- Rules are snapshotted and **stably sorted by specificity, descending**. Ties keep config order,
  which is id order for the default config (`:1037-1039`).
- Dispatch tables (`:256-300`): `skipReport` rules are never dispatched. Rules without keywords are
  candidates on every pass. Keywords are lowercased again and deduplicated per rule.
- The keyword matcher is an Aho–Corasick automaton over the sorted unique keywords with ASCII case
  folding (`:322`, §3.3).
- Filters are compiled (`scan/filter.go`). Regexes compile lazily, and a backend compile failure
  stops the scan.

### 3.2 Per-fragment algorithm (R)

`detectWithScratch` (`scan/scanner.go:747-950`). Sources have already applied the prefilter: the
walker on paths (§2.2), `File.fragments` on each file's and member's attributes
(`file.go:100-117`), git on each path's attributes, and `Reader` on stdin attributes. The scanner
itself never evaluates `prefilter` (`:223-226`).

```
findings = []; prior = index over findings            // owners for §3.9
current = fragment.Raw; segments = []; depth = 0
loop:
  candidates = { rules with a keyword hit in `current` (§3.3) } ∪ { rules without keywords }
  for rule in candidates, in specificity order:
     if rule is path-only and (depth > 0 or fragment.fs.first_fragment == "false"): skip   (:844)
     for m in detectRule(fragment, current, rule, segments, prior):      // §3.5–§3.8
        if !confidenceMeets(m.confidence, --confidence): drop                     (:858-863)
        h = fingerprint(m.value)                                                  (:866)
        if h ∈ ignored: drop                                                      (:867-872)
        if m.value != "": m.fingerprint = format(h)
        if depth > 0 and rule has components and a prior finding (from an earlier pass)
           has the same rule id, location and value: replace its component_sets and stop  (:876-883)
        append m to findings and index it
  depth += 1
  if depth > maxDecodeDepth: break                                                (:900-905)
  current, segments = decode(current, segments)                                   (§4)
  if no segments: break
findings = finalFilter(findings)                                                  (§3.9, :941)
if --redact: mask other findings' values in each finding's text                   (§6.4, :943-948)
```

Findings dropped by confidence or ignore are never indexed, so they never suppress others (§3.9).

### 3.3 Keyword gate (R)

The matcher (`internal/ahocorasick/matcher.go:12-45, 55-…, 202-313`) reports every occurrence,
overlapping ones included, of every keyword in `current` (the current decode pass text, not only
the original). A rule is a candidate if any of its keywords occurs. Matching:
- ASCII letters match case-insensitively.
- The multibyte runes `ſ` (U+017F) and `K` (U+212A, Kelvin) in the text match `s` and `k`.
- Any other non-ASCII byte never matches a keyword byte. A keyword that contains a non-ASCII byte
  can never match, and its rule runs only if another keyword matches (`matcher.go:66-71`).

Guards (`scan/context_guard.go`, `scan/assignment_guard.go`) can reject a keyword hit that "no
match could use". They are designed as necessary conditions, so semantically a rule runs if and
only if a keyword occurs. **Δgl**: gitleaks lowercases the whole fragment with Unicode
`strings.ToLower`, so `K` matches `k`, `İ` matches `i̇`, and `ſ` does not match `s`.

**Component rules bypass the keyword gate.** During assembly they always run on the whole
fragment text (§3.8).

### 3.4 Regex matching

#### 3.4.1 Engine (R/O)
`--regex-engine` (default `re2`; `stdlib` is the alternative; `--regexp-engine` is a hidden alias)
selects the engine for rule regexes, rule path regexes, `matchesAny`/`findMatch` and the source
prefilter (`cmd/root.go:182-193`, `scan/options.go:45-56`, `sources/prefilter/prefilter.go:38`).
The Expr `matches` operator **always uses Go's stdlib `regexp`** (expr VM `OpMatches`, (I) from
the expr-lang source). Both engines have RE2 syntax and leftmost-first (Perl) semantics. `\b`,
`\w` and `\s` are ASCII. `(?i)` uses Unicode simple folding. There is no backtracking, lookaround
or backreference.

**Invalid UTF-8 differs (O):** with `re2`, an invalid byte matches nothing, not even `[^\s"]` or
`.`. A match cannot span it, but matching continues after it. With `stdlib`, an invalid byte
reads as U+FFFD (width 1) and matches negated classes and `.`. Example: rule
`secret[^\s"]*` on `secret\xffabc` gives `secret` with re2 and `secret\xffabc` with stdlib.

#### 3.4.2 Iteration (R)
Matches are Go `FindAllStringSubmatchIndex(text, -1)` over the whole `current` text
(`scan/spans.go:118-136`): successive non-overlapping leftmost-first matches. After an empty
match, the next search starts one rune later, and an empty match right after a previous match is
not reported (Go semantics, (I)). Capture indexes of a match are kept. The extracted value is
never re-matched (`scan/scanner.go:1370-1372`). **Δgl**: gitleaks re-runs the regex on the
trimmed match text to pick the secret group (bleak `detect/detector.blood:224, 291-311`), so
anchors and boundaries can differ.

#### 3.4.3 Optimizations that must be transparent (R; divergence risks (I))
`compileRule` (`scan/scanner.go:1061-1107`) derives search windows around keywords and literal
anchors (`internal/regexspan`), required bytes and literals, and literal guards. Windows are only
built when every match must contain the anchor, with byte or newline bounds, and are padded by 4
bytes to the nearest rune start (`internal/regexspan/plan.go:450-525`). Matches inside a window
are shifted back to fragment offsets (`scanner.go:1204-1229`). Reference model: run the regex
over the whole text when the rule is a candidate. In theory a windowed search could differ from a
whole-text search through `^`/`\A` at a window start, or through leftmost-first choices across
window edges. No such case was found. Treat any difference from the oracle here as a bug to report.

### 3.5 Path rules (R)

`rulePathMatchesFragment` (`scan/scanner.go:671-680`): false if the fragment has no `path`.
Otherwise the rule's `path` regex is matched against the fragment path: the full path including
`!` for archive members, as spelled by the source (§2.2.2).
- **Path-only rule** (`:1130-1146`): only on the plain pass (no decode segments), and only when
  `fs.first_fragment` is not `"false"` (`:844`). That means once per file, once per git hunk, and
  never for stdin without a path. If the path matches, it produces a finding with
  `match.full = "file detected: " + path`, `match.value = ""`, no line or column, the rule's tags
  and confidence, and the fragment attributes (`:682-696`). It goes through the global and rule
  filters with the inputs in §8.3 (`:1759-1787`), then the confidence and ignore checks of §3.2.
  The ignore check uses `sha256("")`.
- **Path + regex rule** (`:1148-1155`): the path must match before the regex runs.

**Δgl**: gitleaks also checks a Windows-style path and per-rule path allowlists.

### 3.6 Per-match processing (R)

For each regex match `idx` (full match `[s, e)` in `current`), in this order
(`scan/scanner.go:1241-1477`):

#### 3.6.1 Trimming and decoded-pass gating
- `full = current[s:e]`. `trimmed = TrimLeft(full, "\n")`. `secret = TrimRight(trimmed, "\n")`.
  Only `\n` is trimmed, not `\r` (`:1243-1246`).
- On a decode pass (`segments` non-empty): `segs` = current-pass segments whose decoded range
  intersects **or touches** `[s, e]` (`internal/codec/segment.go:120-129`). If `segs` is empty,
  the match is skipped as already seen on an earlier pass (`:1248-1263`). Exceptions:
  component-rule evaluation (always kept), and a rule with components where some component regex
  touches a current segment (`hasDecodedComponent`, `:1501-1530`).

#### 3.6.2 Value (valueGroup) (R)
`captureSpan` (`scan/spans.go:89-103`):
- `valueGroup = k > 0`: group k's span. A non-participating group gives an **empty value**. The
  value is taken untrimmed from `current`.
- `valueGroup = 0`: the **first capture group (named or not) with a non-empty span**. Otherwise
  the trimmed full match (`[s + leadingNewlines, s + leadingNewlines + len(secret))`).

(O): `key(=)?(x)?([a-z]*)` on `key=abc` gives value `=`. `pw:(a)?(b+)` with `valueGroup=1` gives
value `""`.

#### 3.6.3 Location (R)
- **Plain pass:** `matchIndex = [s, s + len(secret)]`. The start is **not** advanced past trimmed
  leading newlines, a preserved gitleaks quirk (`:1286-1289`).
- **Decoded:** `matchIndex = OriginalRange(segments, s, e)`, untrimmed (§4.4).
  `encodings, decode_depth = Decoding(segs)`. For the filter only:
  `currentLine = CurrentLine(segs, current)` (`:1282-1285`).
- **Unchanged match kept on a decode pass** (components): trim the end, then map with
  `OriginalRange`. `encodings`/`decode_depth` come from `EarlierSegments`, and `currentLine` is
  the `\n`-bounded line in `current` (`:1290-1301`).
- Line table over the **original** `fragment.Raw` (`scan/location.go:24-45`): `offsets = [0] +
  [i+1 for each '\n' at i, while i+1 < len]`. `lineOf(o)` = binary search: when found, index+1;
  otherwise the insertion index (the first line maps to 1) (`:48-56`).
- `startLine = lineOf(m0)`, `endLine = lineOf(m1)` (m1 is exclusive).
  `startColumn = m0 − offsets[startLine−1] + 1`. `endColumn = m1 − offsets[endLine−1]` (the
  1-based inclusive end column) (`:58-79`).
- When `startLine == 1`, add `fragment.StartColumnOffset` to `startColumn`, and likewise
  `endColumn` when `endLine == 1` (`scanner.go:1311-1317`).
- Reported lines: `StartLine = fragment.StartLine − 1 + startLine`, and the same for `EndLine`
  (`:1321, 1334-1339`).
- `match.line` (internal, not serialized) = `Raw[offsets[startLine−1] : offsets[endLine]]`, or to
  the end of `Raw`. It **includes the trailing `\n`** of the last covered line when one exists.

Examples (O): `long.txt` line 2 with the secret at byte 150003 of the line reports
`start_column 150004` across a chunk split. A base64-encoded secret reports the columns of the
whole base64 token (`6..73`).

#### 3.6.4 Allow markers (R)
If any allow signature is a **case-sensitive substring of `match.line`** (all lines spanned by
the match, original text, including the trailing newline), the match is dropped (`:1362-1365`,
`scan/utils.go:274-281`). This happens before captures, specificity and filters, and applies to
component matches too. **Δgl**: gitleaks accepts only `gitleaks:allow`.

#### 3.6.5 Captures (R)
`match.captures` = named groups whose span is participating and non-empty, keyed by name, with
text from `current` (decoded text on decode passes) (`:1373-1384`). The map is absent when there
are none.

#### 3.6.6 Early specificity check (R)
The match is dropped if a prior finding of this fragment (earlier rules this pass, or earlier
passes) suppresses it (§3.9) (`:1386-1388`). Component evaluation has no prior index.

#### 3.6.7 Context (R)
With `--match-context`, `match.context = Extract(fragment.Raw, matchIndex, spec)` on the
original text (§6.5) (`:1394-1396`).

#### 3.6.8 Filters (R)
If a global or rule filter exists, the inputs are built (§8.3) and evaluated **global first, then
rule** (`:1401-1465`). After each evaluation, a `confidence` written by `setConfidence` is
promoted to the finding (`:700-708`). Result `true` drops the match. **An evaluation error logs a
warning and keeps the match** (`:1439-1448, 1455-1464`). A non-bool result is an error. Example:
`fromBase64` of invalid input makes `mapbox-api-token`'s filter fail, so the finding is kept.

#### 3.6.9 Entropy field
`match.entropy` = byte Shannon entropy of the non-empty value, formatted with Go `%#.3g`, for
example `5.07`, `4.00` or `0.00` (`:1473-1475`, `internal/exprruntime/bindings_filter.go:234-251`).

### 3.7 Confidence promotion order (R)
Initial `finding.confidence` = the source attribute `confidence` (if present), then **overwritten
by the rule's `confidence` when non-empty** (`scanner.go:1347-1350`). Filters may override it with
`setConfidence("low"|"medium"|"high")` (an invalid value is an eval error). `--confidence`
applies to the final value (§3.12).

### 3.8 Components (multipart rules) (R)

Only for a rule with components, after its primary matches are collected
(`scan/scanner.go:1479-1484, 1533-1691`):
1. With no primaries, return nothing.
2. Each component rule runs on the **same `current` text and segments**, in component declaration
   order, with "component mode": `skipReport` does not stop it, the keyword gate and windows are
   bypassed, its own path check, allow markers, global and rule filters apply, unchanged matches
   on decode passes are kept, it does not expand its own components, there is no early
   specificity check, and **its confidence is not checked against `--confidence`**.
3. For each primary, for each component `c`:
   - Keep the component matches *within proximity* (§3.8.1).
   - A kept match whose value fingerprint is ignored is removed (§3.11).
   - A kept match on a decode pass marks the combination as new when it overlapped a current
     segment.
   - A non-empty value gets its fingerprint.
   - If `c` is required and nothing remains: when only ignored matches were in range, the primary
     is dropped. Otherwise the primary is dropped as missing.
4. On a decode pass, a primary is emitted only if it or one of its kept components touched a
   current segment (`hasNew`, `:1626, 1683-1685`).
5. `component_sets = buildComponentSets(kept)` (`scan/components.go:13-88`): group kept matches by
   rule id in first-occurrence order (component order, then match order). Take the Cartesian
   product in mixed-radix order (the **last** component varies fastest), capped at **100 sets**
   (`internal/limits`). `component_sets_truncated = true` when the full product exceeds 100. No
   kept matches gives no sets (field omitted).

Each component entry reports `rule_hash`, `rule_id`, `optional`, `match` (with fingerprint and
entropy), `location`, `encodings` and `decode_depth` (`report/finding.go:154-164`).

#### 3.8.1 Proximity (`within`) (`scan/scanner.go:1693-1755`, `internal/contextwindow/contextwindow.go:46-104`)
`within` is parsed like `--match-context`: comma-separated tokens `[+|-]N[C|L]` (case-insensitive,
default unit `C`). An `L` amount becomes `N−1`. `-` sets "before", `+` sets "after", and no sign
sets both. Each side takes the maximum over tokens. Any `L` token makes it **box mode**; only `C`
tokens make it **column mode**. `""` or `"0"` means no constraint.
- **No constraint:** every component match is in range.
- **Box mode (lines):** in range iff `primary.StartLine − LB ≤ comp.StartLine ≤ primary.EndLine +
  LA`. When the primary is on a single line and the column bounds are > 0, it also needs
  `max(primary.StartColumn − 1 − CB, 0) ≤ comp.StartColumn − 1 < primary.EndColumn + CA`. So
  `5L` means ±4 lines.
- **Column mode:** convert locations back to `fragment.Raw` offsets (subtracting
  `StartColumnOffset` on the fragment's first line). In range iff `compStart ≥ max(primStart −
  CB, 0)` and `compStart < min(primEnd + CA, len(Raw))`. If a conversion fails, it is not in range.

(O): `adobe-client-secret` with optional `adobe-client-secret-identifier` (`within = "5L"`) and
identifiers on lines 1 and 3 gives two component sets, line 1 first.

### 3.9 Specificity and final filtering (exact) (R)

`isSuppressedByOwner(f, owner)` (`scan/scanner.go:1853-1876`) is true iff
`f.rule_id ≠ owner.rule_id` **and** `f.attr["git.sha"] == owner.attr["git.sha"]` (both empty
outside git) **and** one of:
- `overlap(f.loc, owner.loc)` and `owner.value` contains `f.value` (substring, so an empty
  `f.value` always qualifies) and `spec(owner.rule) > spec(f.rule)`;
- some component `c` in any of the owner's component sets has `c.rule_id ≠ f.rule_id`,
  `overlap(f.loc, c.loc)`, `c.value` contains `f.value`, and `spec(c.rule) > spec(f.rule)`.

`overlap(a, b)` (`scan/utils.go:268-272`): `a.path == b.path`, both `start_line > 0`, and the
inclusive (line, column) ranges intersect:
`(a.SL < b.EL || a.SL == b.EL && a.SC ≤ b.EC) && (b.SL < a.EL || b.SL == a.EL && b.SC ≤ a.EC)`.
Path-only findings never overlap anything.

Owners are the findings of **the same fragment** accepted so far: added to the list, which
excludes matches dropped by confidence or ignore. The line/block indexes only speed this up
(`scan/utils.go:196-264`).
- **Early check** (§3.6.6): against owners accepted so far, which are higher-specificity rules of
  this pass and everything from earlier passes.
- **Final filter** `filterIndexed` (`scan/scanner.go:1794-1825`), after all passes:
  1. Drop a top-level finding whose `(rule_id, start_line, start_column, end_line, end_column,
     value)` equals a component inside any finding's component sets in this fragment.
  2. Drop a finding suppressed by **any** accepted finding of the fragment. The owner set is all
     accepted findings, including ones this step also drops.

Example (O): `api_key = "ghp_…"` gives only `github-pat`, because the `generic-api-key` match
(spec −100) is suppressed.

**Δgl**: gitleaks has no specificity. It drops `generic-api-key` findings that overlap other
rules' findings by a special case, and its allowlists do the rest.

### 3.10 Ignore file (R)

`--ignore-file PATH` (env `BETTERLEAKS_IGNORE_FILE`) is never auto-loaded (`cmd/scan_flags.go:20`).
Parsing (`fingerprint/fingerprint.go:55-104`): split into lines (1 MiB max per line), trim
whitespace, skip empty lines and lines starting with `#`. Each entry is 64 hex characters (any
case), or `hmac-sha256:` (lowercase prefix) followed by 64 hex characters. A `sha256:` prefix is
invalid. Invalid lines print `warning: PATH:LINE: <reason>; entry ignored` to stderr and are
skipped (`cmd/root.go:560-565`). Duplicates are removed.

Matching (`scan/scanner.go:866-872, 1489-1494, 1634-1641`): the fingerprint is `SHA-256(value
bytes)`, or `HMAC-SHA-256(key, value)` with `--hmac-key`/`BETTERLEAKS_FINGERPRINT_HMAC_KEY`
(non-empty; the flag wins; `cmd/fingerprint.go:17-32`). It covers the exact `match.value` bytes,
independently of rule and location. An ignored primary is dropped, and so is **every other rule's
finding with the same value** ((O): ignoring `github-pat`'s value also removes the overlapping
`generic-api-key` match). Ignored components count as absent (§3.8). The reported
`match.fingerprint` is the lowercase hex digest, prefixed with `hmac-sha256:` when keyed.

**Δgl**: `.gitleaksignore` holds `commit:file:rule:line` fingerprints and is auto-loaded from the
target. betterleaks' format and semantics are unrelated.

### 3.11 Allow markers (see §3.6.4)
`--allow-signature S` (repeatable, non-empty, literal) **replaces** the defaults.
`--no-allow-signatures` disables all markers. Combining the two is an error
(`cmd/scan_flags.go:21-22, 47-54`, `cmd/root.go:399-403`).

### 3.12 Confidence (R)
`--confidence` takes `low|medium|high`, case-insensitive and trimmed. An invalid value is a parse
error (exit 80) (`internal/confidence`). `Meets(v, min)` is true when `min` is empty or `v` is not
one of the three values (so empty or custom confidences always pass). Otherwise it compares ranks
low=1, medium=2, high=3. It applies to top-level findings after filtering, including path-only
findings, but not to components.

### 3.13 Deduplication (R)
There is no deduplication across fragments, files, commits or targets other than
`removeNestedPaths`. Within a fragment, deduplication happens only through §3.9, plus the
decode-pass merge for rules with components (§3.2). Two matches of the same rule at different
columns are two findings. The same secret found on the plain pass and again on a decode pass (for
example a raw `ghp_…` inside a percent-encoded run) is reported twice ((O)).

### 3.14 Report order (R)
Fragments are detected concurrently (`scan/scanner.go:450-665`), and findings are emitted per
fragment in completion order, so **the order across fragments is not deterministic**. Within one
fragment the order is: decode pass, then rule order (specificity descending, then config order),
then match order. **Δgl/bleak**: bleak sorts findings.

### 3.15 Entropy, tokenRatio and token efficiency (R)
- `entropy(s)` (Expr): Shannon entropy over **bytes**: `−Σ p·log2 p`, with `p = count(byte)/len`,
  and 0 for `""` (`bindings_filter.go:234-251`).
- `finding["entropy"]` (filter input, a string): formatted with `strconv.FormatFloat(x, 'g', -1,
  64)` from `scan.shannonEntropy`, which counts **runes** for non-ASCII input but divides by the
  **byte** length (`scan/utils.go:151-194`). Same as `entropy()` for ASCII input.
- `tokenRatio(s)` (`bindings_filter.go:272-291`): `a = s`, with `\n` and `\r` removed when
  `len(s) < 20` and `s` contains either. The result is `len(a) / cl100kTokenCount(a)` in bytes, or
  0 when the count is 0.
- cl100k_base count (`internal/tokenizer/tokenizer.go:16-194`): the embedded tiktoken rank file
  (100256 ranks). Split with the `regexp2` (.NET semantics) pattern
  `(?i:'s|'t|'re|'ve|'m|'ll|'d)|[^\r\n\p{L}\p{N}]?\p{L}+|\p{N}{1,3}| ?[^\s\p{L}\p{N}]+[\r\n]*|\s*[\r\n]+|\s+(?!\S)|\s+`.
  A piece that is itself a rank counts 1. Otherwise apply byte-pair merging: repeatedly merge the
  adjacent pair with the lowest rank (the leftmost on ties) until no pair is a rank, and count the
  parts. For non-ASCII text, pieces are rebuilt from runes, so invalid bytes become `EF BF BD`
  (I/R).
- `failsTokenEfficiency(s)` is registered but unused by the default config
  (`bindings_filter.go:293-309`). It needs the embedded NLTK word list
  (`internal/words/search.go`).

**Δgl**: gitleaks has a numeric `entropy` threshold (`entropy <= threshold` drops) and no token
ratio.

---

## 4. Decoding

### 4.1 Passes (R)
`--max-decode-depth N` (default `limits.DefaultDecodeDepth = 5`, must be ≥ 0) means pass 0 (the
original text) plus up to N decode passes (`scan/scanner.go:899-932`, `internal/limits`). Each pass
decodes the previous pass's text, and stops early when no segment decodes. `0` disables decoding.
Every decoding pass runs keyword matching again on the decoded text (§3.3).

### 4.2 Segment discovery (R)
`appendEncodingMatches` (`internal/codec/encodings.go:175-451`) tokenizes the text left to right.
Semantic model (the skipping code at `:189-216` only fast-forwards over spans where no token can
start):
- **Percent:** at `%` with two hex digits following, the token runs to the end of the **last**
  `%XX` on the same line (it never crosses `\n`), whatever lies between (`:222-242`).
- **Unicode code points:** at `U+XXXX` (4 hex digits) followed by whitespace (` \t\n\r\f\v`) or end
  of text, the token absorbs further `U+XXXX` items separated by runs of whitespace, each also
  followed by whitespace or end (`:244-285`).
- **Unicode escapes:** at `\`:
  - `\\uXXXX` (two backslashes, `u` or `U`, 4 hex). The first item needs a byte **after** it
    (`i+7 < n`), so a trailing double-backslash escape at the very end of the text is not decoded.
  - `\uXXXX`.
  - Either form then absorbs directly following `\\uXXXX` or `\uXXXX` items (`:287-375`).
- **Hex/Base64 runs:** at a byte in `[0-9A-Za-z_/+-]`, take the maximal run of that class. A run of
  only hex digits with length ≥ 32 is a **hex** token (no `=`). Otherwise a run of length ≥ 16
  plus up to two following `=` is a **base64** token, if its first 4 bytes could decode to 3
  printable bytes (`possibleBase64Prefix`, `base64.go:79-88`). Scanning resumes after the run,
  not the `=` (`:377-421`).
- Otherwise move to the next byte.

Precedence: percent 4, unicode 3, hex 2, base64 1. A token is dropped when it overlaps **or
touches** its predecessor or successor in the token list and that neighbour has strictly higher
precedence (`:426-450`, `startEnd.overlaps`). A higher-precedence token that later fails to decode
still drops its neighbour. A token whose decode returns `""` produces no segment
(`decoder.go:83-89`).

On passes ≥ 2, only lines touched by previous segments are re-tokenized, unless they cover at
least half the text or contain `U+` (`decoder.go:131-182`). This is equivalent to tokenizing the
whole text again (I: an unmodified line yields the same failed or suppressed candidates).

### 4.3 Decoders (R)
"Printable" means a byte in `0x09..0x7E`, which includes TAB, LF, VT, FF, CR and other control
bytes `0x09-0x1F` (`internal/codec/ascii.go:3-11`).
- **percent** (`percent.go`): replace each `%XX` where both digits exist and are hex. Every
  decoded byte must be printable, or the whole token fails. Other bytes are copied unchanged.
- **hex** (`hex.go`): even length, at least one digit `0-9`, and every decoded byte printable.
- **base64** (`base64.go:20-61`): needs at least one of `0-9 + / - _`. Try Go `StdEncoding`,
  `RawURLEncoding`, `RawStdEncoding`, then `URLEncoding`, and accept the first that decodes without
  error to all-printable bytes. Go decoders accept non-zero padding bits. **Δgl**: gitleaks tries
  only `StdEncoding` and `RawURLEncoding`.
- **unicode** (`unicode.go:30-130`): `U+XXXX` → UTF-8 of the code point. A single space or tab
  between two items is dropped, and other whitespace is kept. Escapes `\uXXXX`/`\\uXXXX` → UTF-8.
  Output bytes are **not** checked for printability. Surrogates encode as `EF BF BD` (Go
  `utf8.EncodeRune`).

### 4.4 Segments, depth and location mapping (R)
Each segment records its encoded range (in the previous pass's text), its decoded range (in this
pass's text, shifted by earlier replacements), its kinds (bit OR, including the kinds of
predecessor segments that touch its encoded range), its depth (`1 + predecessors[0].depth`, which
is the pass number), and all segments of the previous pass (`decoder.go:81-122`,
`segment.go:6-25`).
- `OriginalRange(segs, s, e)` (`segment.go:94-118`): for each pass from newest to oldest, map
  `e` (rounded up) and then `s` (rounded down). Inside a decoded segment, an offset maps to the
  segment's encoded end (end, when the range is non-empty) or encoded start (start). After a
  segment, it maps 1:1 shifted by the length change. The result is a range in the original
  `fragment.Raw`.
- `encodings` = distinct names of the OR'd kinds, in the fixed order `percent, unicode, hex,
  base64` (not the decoding sequence). `decode_depth` = the depth of the first overlapping segment
  (`segment.go:29-51`).
- `match.full`, `match.value` and the captures hold **decoded** text, while the location and
  `match.line` refer to the **original** encoded bytes ((O): `enc.txt` reports the base64 token's
  columns and `full = ghp_…`).
- `CurrentLine` (filter `line` for decoded matches): from the `\n` at or before the merged decoded
  start (the `\n` is **included**, or from 0 when there is none) up to the next `\n` after the
  merged end (`segment.go:55-89`).

(O) depth 5 on a double-base64 token: `encodings ["base64"], decode_depth 2`. Hex: `["hex"], 1`.
Percent: `["percent"], 1`. `\u006b…`: `["unicode"], 1`.

---

## 5. Archives (fs; git binaries §2.6.5)

Flag `--max-archive-depth` (default **8**, `cmd/directory.go:27`). **Δgl**: the gitleaks default
is 0, and bleak does not expand archives.

Identification (`sources/filesystem/file.go:96-233`, `archive_probe.go`), with
`BuiltinArchiveFormats = true` (`cmd/directory.go:93`):
- **depth > 0:** **identify by content.** Read at least 512 bytes, then:
  - Compression magic (`archive_probe.go:302-349`): gzip `1f 8b`, zstd `28 b5 2f fd`, zlib (a
    valid RFC 1950 header, first byte in `08 18 … 78`, or `(`), bzip2 `BZh`, xz `fd 37 7a 58 5a
    00`, lz4 `04 22 4d 18`, lzip `LZIP`, MinLZ and Snappy framing. Brotli only when the name ends
    in `.br`.
  - Archive magic (`:358-378`): zip `PK\3\4` or `PK\5\6`, RAR 4/5, 7z.
  - tar: a 512-byte header whose checksum matches (`:383-421`), confirmed by the tar reader.
  - Compressed streams are checked inside for tar, zip, RAR or 7z, which makes `CompressedArchive`
    (for example `.tar.gz`) (`:210-243`).
  - If content identification fails and the name has a built-in archive extension (`.gz .xz .lz
    .mz .sz .s2 .br .zz .7z .zip .tar .rar .bz2 .lz4 .zst` or an inner `.tar.` segment; `.tgz` is
    treated as `.tar.gz`), identify by name. A `.gz` name whose content matches nothing stays a
    plain file (`file.go:154-164`).
  - Anything else, or an identification error, is scanned as text.
- **depth = 0:** a `.tar` extension is identified by content, other built-in extensions by name,
  and other files are scanned as text (`file.go:165-171`).
- An identified archive at `archiveDepth + 1 > max` is **skipped entirely, not scanned as text**,
  with a warning when max > 0 (`file.go:182-201`). With depth 0, a `foo.zip` is neither expanded
  nor scanned.

Expansion:
- **Extractors** (zip, tar, RAR, 7z, compressed tar; `file.go:242-357`): each **regular** member
  is processed recursively at `archiveDepth + 1`. Its path is `filepath.Clean(NameInArchive)`, and
  the reported path is `outer!inner` (outer paths joined with `!` after `ToSlash`, `file.go:523-533`).
  Nesting gives `a.zip!b.zip!c.txt` ((O)). The prefilter is checked on the member's *inner* path,
  and again on the full `!` path, both with `resource=fs.content` (`file.go:328-333, 100-117`). A
  panic or read error skips the archive with a warning.
- **Decompressors** (a plain `.gz` and similar; `file.go:367-404`): the decoded stream keeps the
  **same path** (no `!`, (O) `c.txt.gz`), uses one depth level, and is identified again by content.
- Each member or stream is chunked as in §2.3 and gets `fs.first_fragment` (§2.3).

---

## 6. Report

### 6.1 Output routing (R)
`newFindingCollector` (`cmd/findings_collector.go:44-98`):
- **stdout:** pretty findings unless `-s/--silent` or `-o -`. With `--jsonl`, JSONL envelopes
  instead.
- `-o PATH`: `.json` → JSON document, `.jsonl` → JSONL (extension case-insensitive). `-` →
  stdout, JSON unless `--jsonl`. Any other extension is fatal: `output path "…" must end in .json
  or .jsonl` (exit 1).
- The banner goes to stderr unless `-s` or `--no-banner`. Logs always go to stderr
  (`cmd/root.go:43-59, 208-212`).
- With `--redact`, JSON and JSONL writers get `finding.RedactedCopy(percent)` (§6.4)
  (`:159-161`).
- `num_findings` counts findings delivered to at least one destination, or all findings when there
  is no destination (`-s` without `-o`) (`:139-174`).

### 6.2 Finding JSON (R, verified (O))
Encoding is Go `encoding/json`. Field order is fixed by struct order below, map keys are sorted,
and HTML escaping is **on**: `<`, `>`, `&` become `\u003c`, `\u003e`, `\u0026`; U+2028 and U+2029
become `\u2028`/`\u2029`; other control bytes become `\b \f \n \r \t` or `\u00XX`; DEL is written
raw; invalid UTF-8 becomes the literal U+FFFD character ((O)).

```
Finding (report/finding.go:16-49, 54-60):
  rule_id                 string
  rule_hash               string        omitempty
  description             string        (always present, even "")
  confidence              string        (always present, even "")
  encodings               [string]      omitempty
  decode_depth            int           omitempty
  match                   Match
  attributes              {string:string} omitempty; "path" and "fs.first_fragment" removed;
                                        git.message cut to first line [+ "..."]  (finding.go:62-84)
  location                Location
  analysis                (omitzero; never present in local scans)
  component_sets          [ComponentSet] omitempty
  component_sets_truncated bool         omitempty
  tags                    [string]      omitempty
Match (finding.go:88-124):
  full        string (always)
  value       string (always)
  entropy     number omitempty  — json.Number, Go "%#.3g" of byte entropy (e.g. 4.22, 4.00, 0.00);
                                  absent when value == ""
  fingerprint string omitempty  — 64 lowercase hex, or "hmac-sha256:"+hex; absent when value == ""
  captures    {string:string} omitempty
  context     string omitempty  — only with --match-context
Location (finding.go:128-134): path, start_line, end_line, start_column, end_column — all
  omitempty (path-only findings carry only "path"; stdin findings have no "path").
ComponentSet: { components: [ComponentFinding] }  (analysis reduced to status/severity → omitted)
ComponentFinding (finding.go:154-164): rule_hash (omitempty), rule_id, optional (omitempty),
  match, location, encodings (omitempty), decode_depth (omitempty)
```

### 6.3 Documents (R, (O))
**JSON file or `-o -`** (`cmd/findings_collector.go:85-87, 323-336`, `report/json.go:10-88`), byte
exact:

```
{\n "schema_version": "1",\n "findings": [
  for each finding: ("\n " for the first, ",\n " after) + json.MarshalIndent(f, prefix=" ", indent=" ")
  close: "]\n" when there are no findings, else "\n]\n"
,\n "scan": <json.MarshalIndent(scan, " ", " ")>\n}\n
```

So the closing `]` is at column 0 and is followed by a line `,` and then ` "scan": {`.

**JSONL** (`report/json.go:45-54, 90-96`, `findings_collector.go:323-329`): one compact line per
finding, `{"schema_version":"1","finding":{…}}\n`, then a final line
`{"schema_version":"1","scan":{…}}\n`. When stdout has JSONL and `-o` names a file, both get the
envelopes and both get the scan line.

**Scan metadata** (`report/report.go:19-74`, filled by `cmd/findings_collector.go`,
`cmd/root.go:618-631`), in this order:

```
state               "complete" | "incomplete" (any scan error or cancellation)
source              { type: "filesystem"|"git"|"stdin", targets?: [as typed; fs after
                      removeNestedPaths; omitted for stdin; remote URLs redacted] }
started, finished   RFC3339Nano UTC with trailing zeros trimmed, e.g. "2026-12-29T09:20:03.243629Z"
betterleaks_version "2.0.3"
config_hash         §1.8 (after rule selection)
bytes_scanned       §2.5
num_findings        int
confidence_counts   { high, medium, low, none (""), other (custom) }
severity_counts     { high, medium, unknown, none }       — local scans: all in "none"
status_counts       { valid, invalid, revoked, needs_validation, unknown, error, none } — all "none"
```

### 6.4 Redaction (R)
`--redact` alone means 100. `--redact=P` takes P in 0..100, and P > 100 is fatal (exit 1). The
flag is boolean-like, so `--redact 50` means 100 with `50` read as a positional path
(`cmd/scan_flags.go:98-120`, `scan/options.go:147-155`). Two stages:
1. **Scanner, per fragment** (`scan/scanner.go:943-948`, `report/finding.go:247-275`): when the
   fragment has ≥ 2 findings, or values were suppressed by confidence, ignore or ignored required
   components, the set of all their values and captures (plus suppressed ones) is masked inside
   each finding's `full`, `line` and `context`, components included. `value` and `captures` are
   left alone.
2. **Output** (`RedactedCopy`, `report/finding.go:167-212`): the secret set is the finding's own
   value, its captures, and every component's value and captures. Non-empty, deduplicated,
   **longest first** (stable) (`report/credential.go:159-176`). Occurrences are replaced in
   `rule_id`, `description`, `confidence`, `location.path`, attribute keys and values, `tags`,
   `full`, `value`, `captures`, `context`, and the component rule ids, paths and matches.
   Replacement is Go `strings.NewReplacer(secret1, mask1, …)`: left to right, non-overlapping, and
   at each position the earliest pair in list order wins.

Mask (`report/finding.go:313-372`): at 100, `REDACTED`. Otherwise
`MaskSecret(s, P) = first round_half_even(runeCount · (100−P)/100) runes + "..."`. When a shorter
secret occurs in the visible part of a longer one, the longer mask is cut to end at the shorter
secret's visible prefix, followed by `...`. `fingerprint` and `entropy` keep their unredacted
values ((O): `--redact=50` on a 40-character token gives its first 20 characters plus `...`).

### 6.5 Match context (R)
`--match-context` uses the same grammar as `within` (§3.8.1). An invalid value is fatal. It is
extracted from `fragment.Raw` (the chunk, not the whole file) with the original `matchIndex`
(`internal/contextwindow/contextwindow.go:118-183`):
- **Column mode:** `Raw[max(s−CB, 0) : min(e+CA, len)]`.
- **Box mode:** from the start of the line `LB` lines before the match line to the end of the line
  `LA` lines after (`\n` excluded). For a single-line match with column bounds, every line is cut
  to `[max(matchCol−CB, 0), matchCol+len+CA)`, and a line shorter than the cut start is kept from
  0. `1L` means the match's own line without `\n` ((O)).

### 6.6 Exit codes (R, (O))
`findingSummaryAndExit` (`cmd/root.go:618-677`), `runCLIWithErrorHandling` (`:272-307`):

| Situation | Exit |
|---|---|
| Scan completed, no findings | 0 |
| Findings | `--exit-code` (default 1) |
| Scan error or incomplete (missing target, source error, cancellation, setup failure) | 1, even with findings |
| Fatal setup error (config, output path, scanner options, `--redact` > 100) | 1 |
| Unknown flag | 126 |
| Other Kong parse or validation error (bad `--confidence`, `--jobs` < 0, …) | 80 |
| No arguments | prints help, 0 |

---

## 7. CLI

### 7.1 Global flags (`cmd/root.go:69-76`)
`-c/--config PATH`; `-l/--log-level` (`trace|debug|info|warn|err|error|fatal`, default `info`; an
unknown level logs a warning and uses info); `--no-color`; `--regex-engine re2|stdlib` (default
`re2`); `-V/--version` (prints `2.0.3`, exits 0).

### 7.2 Commands relevant here (`cmd/root.go:78-98`)
- **Bare targets** (`auto`, the default command with arguments, `cmd/auto.go`): with several
  targets, all must exist and they are scanned as `filesystem`. A single existing local path is
  **always `filesystem`, even a Git checkout** (`sources/auto/auto.go:70-96`). A non-existent
  non-URL is an error (exit 1). URLs go to remote commands (out of scope). `auto` takes the
  `filesystem` flags. **Δgl**: gitleaks has no bare-path form.
- `filesystem` (alias `fs`) `[path…]` (default `.`).
- `git [repo]` (default `.`; an existing path wins over a URL spelling; a missing path is an error).
- `stdin`.
- `version`: prints `2.0.3\n`.
- `config check|show [toml|ids]|path|hash [--rule ID] [path]` (`cmd/config.go`). `config path`
  prints the source label (§1.6). `config hash` prints §1.8.
- Flags may appear before the command name. `cliParser` moves them after it
  (`cmd/cli_parser.go:54-126`).

### 7.3 Scan flags shared by fs, git, stdin and auto (`cmd/scan_flags.go:14-41`)

| Flag | Default | Notes |
|---|---|---|
| `--hmac-key KEY` | env `BETTERLEAKS_FINGERPRINT_HMAC_KEY` | §3.10 |
| `-j/--jobs N` | 0 = 4·GOMAXPROCS | Detection workers. No effect on results. Must be ≥ 0. |
| `--max-decode-depth N` | 5 | §4.1 |
| `--disable-rule`, `--isolate-rule` (`-dr`, `-ir`) | — | §1.7 |
| `--ignore-file PATH` | env `BETTERLEAKS_IGNORE_FILE` | §3.10 |
| `--allow-signature S` (repeatable), `--no-allow-signatures` | defaults §3.1 | §3.11 |
| `-o/--output PATH` | — | §6.1 |
| `--jsonl` | false | §6.1 |
| `-s/--silent` | false | No terminal findings and no banner. |
| `--no-banner` | false | |
| `--confidence L` | any | §3.12 |
| `--redact[=P]` | off | §6.4 |
| `--match-context SPEC` | — | §6.5 |
| `--exit-code N` | 1 | §6.6 |
| `-v/--validate`, `-a/--analyze`, `--status`, `--provider-*`, `--diagnostics*` | — | Out of scope. `--status` requires `-v` or `-a`. |

fs and auto add `--max-archive-depth` (8), `--max-target-megabytes` (0 = unlimited; MB × 10⁶
bytes) and `--follow-symlinks` (`cmd/directory.go:25-31`, `cmd/auto.go:13-19`). git adds
`--max-archive-depth` (8), `--revision`, `--commit-list-file`, `--since`, `--until`, `--author`,
`--committer`, `--max-commits`, `--git-max-blob-mib` (64), `--include`, `--exclude`,
`--platform`, `--allow-external-objects`, and the URL-only `--token`, `--clone-ref` and
`--clone-all-refs` (`cmd/git.go:22-41`). git has **no** `--max-target-megabytes` and no
`--log-opts`. stdin adds `--git-diff` and `--set-attr k=v` (`cmd/stdin.go:17-21`).

**Δgl**: gitleaks uses `-f/--report-format`, `-r/--report-path`, `-v` (verbose, whereas
betterleaks `-v` means validate), `--baseline-path`, `--log-opts`, `--enable-rule`,
`--gitleaks-ignore-path`, `--ignore-gitleaks-allow` and `--no-git`. betterleaks has none of these.

---

## 8. Expr in filters and prefilters

### 8.1 Engine and modes (R)
expr-lang v1.17.8. Programs compile with `expr.Env(types)` (unknown identifiers are compile
errors) and `expr.AsBool()` (`internal/exprruntime/runtime.go:206-244, 288-293`). Evaluation
errors (index out of range, a `fromBase64` failure, a non-bool result) count as "not skipped" for
prefilters and "kept" for filters (§3.6.8, `sources/prefilter/prefilter.go:56-60`).

**Prefilter bindings** (`runtime.go:571-578`): `attributes` (map[string]string; a missing key reads
as `""`), `matchesAny`, `containsAny`, `startsWithAny`, plus Expr builtins. A program that is
exactly `matchesAny(attributes["<key>"], [<constant list>])`, like the default, uses a joined regex
with the same result (`bindings_filter.go:84-128`).

**Filter bindings** (`runtime.go:527-548, 562-569`): `finding`, `attributes`, `findMatch`,
`intersects`, `failsTokenEfficiency`, `tokenRatio`, `matchesAny`, `containsAny`, `startsWithAny`,
`entropy`, `setConfidence`, `crypto.sha256(s)` (returns the hex SHA-256), plus builtins.

### 8.2 betterleaks helpers (R, `internal/exprruntime/bindings_filter.go`)
- `matchesAny(values, patterns)` (`:147-153`): compiles `(?:p1)|(?:p2)|…` with the selected regex
  engine (re2 by default, cached). `values` may be a string or a list. A list containing a non-string
  gives false. True if any value matches (`MatchString`, unanchored). Empty patterns give false. An
  invalid pattern is an error.
- `findMatch(s, pattern)` (`:155-161`): leftmost-first `FindString`, `""` when there is no match.
- `containsAny(values, terms)` (`:163-168`): Aho-Corasick over `ToLower(term)` on `ToLower(value)`
  (Unicode lowercasing). True if any term occurs. Empty terms give false.
- `startsWithAny(values, prefixes)` (`:170-180`): case-sensitive `HasPrefix`.
- `intersects(values, candidates)` (`:182-187`): exact equality.
- `entropy(s)`, `tokenRatio(s)`, `failsTokenEfficiency(s)`: §3.15.
- `setConfidence(level)` (`:24-30`): writes `attributes["confidence"]` and returns `level`. An
  invalid level is an error. The value is promoted after each filter (§3.7).

### 8.3 Filter inputs (R, `scan/scanner.go:1398-1434, 1759-1787`; `scan/expr.go:12-34`)
`attributes`: the finding's attributes plus `path` (= `location.path` when non-empty), and
`fs.first_fragment` when present. `finding` (map[string]any):

| Key | Content-match value | Path-only value |
|---|---|---|
| `secret` | `match.value` | `""` |
| `match` | `match.full` (trimmed; decoded on decode passes) | `"file detected: <path>"` |
| `line` | `currentLine` for decoded matches (§4.4), else `match.line` (original lines, trailing `\n` included) | `""` |
| `rule_id`, `description`, `confidence` | finding values (confidence after promotions so far) | same |
| `context` | `match.context` (`""` without `--match-context`) | `""` |
| `captures` | named captures map (nil when there are none) | `{}` |
| `entropy` | string, §3.15 | `"0"` |
| `fragment_raw` | `current`, the **pass text** (decoded on decode passes) | `""` |
| `match_start_idx`, `match_end_idx` | untrimmed match `[s, e)` in `current` | 0 |
| `match_line_start_idx` | 1 + the last `\r` or `\n` before `s`, else 0 | 0 |
| `match_line_end_idx` | the first `\r` or `\n` at or after `e`, else `len(current)` | 0 |

Note: `match.line` splits lines on `\n` only, while the `*_line_*_idx` fields split on both `\r`
and `\n` (`scan/utils.go:283-304`).

### 8.4 Expr features used by the default config (R; builtin semantics from expr-lang source (I))
Counted over the global `prefilter`/`filter` and all 458 rule filters:
- **Literals:** backtick raw strings, `"…"` (escapes) and `'…'`; ints, floats and lists.
  `entropy(...) < 4` compares a float with an int (allowed).
- **Operators:** `|| && !`, `== < <= >= >`, `+` (string concatenation and int addition), `-`,
  `%`, ternary `?:`, `let x = …;` bindings, member access `finding["k"]` and `finding.secret`,
  indexing `parts[1]` (negative indexes count from the end; out of range is an **error**), string
  slicing `s[a:b]` (**byte** offsets; a negative bound counts from the end, bounds are clamped to
  `[0, len]`, and `a > b` becomes `a = b`; `s[:b]` and `s[a:]` are allowed), `contains`
  (substring), `endsWith` (suffix), `matches` (**Go stdlib** regex, compiled when the pattern is
  constant), and closures with `#`.
- **Builtins:**
  - `len` (bytes for strings, elements for lists).
  - `lower` (`strings.ToLower`).
  - `split(s, sep)` (`strings.Split`).
  - `replace(s, old, new)` (ReplaceAll) and `replace(s, old, new, n)` (`strings.Replace`).
  - `join(list[, glue])` (glue default `""`).
  - `map(list, {…#…})`.
  - `max`/`min` over numbers (the variadic form).
  - `repeat(s, n)` (n < 0 is an error, n > 10⁶ is an error).
  - `fromBase64(s)` (Go `StdEncoding`; invalid input is an **error**).
- **Helpers:** `entropy` (450 uses), `tokenRatio` (124), `matchesAny`, `containsAny`,
  `startsWithAny`, `findMatch`, `setConfidence`.

Complex filters worth testing first: `generic-api-key`, `generic-password`,
`generic-credential-uri` and `generic-username` (they use `setConfidence`, slices of
`fragment_raw` and many helpers), `box-api-access-token`, `github-legacy-oauth-client-id`/`-secret`,
`mapbox-api-token`/`mapbox-secret-token` (`fromBase64` + `matches`), `upstash-developer-api-key.1`
and `upstash-redis-rest-url.1`.

---

## 9. Differences from gitleaks 8.30.1 (summary)

1. Config schema: Expr `prefilter`/`filter` replace allowlists, entropy and stopwords;
   `components` replaces `required`; new `valueGroup`, `confidence`, `specificity`, `skipReport`,
   provider expressions, `minVersion` and tests. Unknown keys are rejected (§1.1).
2. Extend: an overriding rule replaces the base rule entirely, and rules are sorted by id after a
   merge (§1.4).
3. No auto-loaded `.gitleaks.toml`. The env names are `BETTERLEAKS_CONFIG(_TOML)` (§1.6).
4. A bare path means a `filesystem` scan, even for a Git checkout (§7.2).
5. fs mode scans `.git/` and binary files. The default config prefilter has a different exclusion
   list (§1.5, §2.2).
6. Symlinked root targets are ignored without `--follow-symlinks` (§2.2.5).
7. `--max-target-megabytes` is checked against file size only, and size-0 files are skipped when
   it is set (§2.2.7).
8. stdin chunks follow ≤ 32 KiB pipe blocks (§2.3).
9. git: a built-in diff (diffmatchpatch line diff with Git-like pruning), first-parent diffs, no
   merge diffs, go-git rename detection, type changes scanned whole, NUL-in-8000-bytes binary
   test, archives in binary blobs (§2.6).
10. Keyword matching folds ASCII case plus `ſ` and `K` (§3.3).
11. The secret group comes from the original submatch indexes, without re-matching (§3.4.2, §3.6.2).
12. Allow markers: `betterleaks:allow` and `gitleaks:allow`, configurable, matched anywhere in the
    spanned lines (§3.6.4).
13. Specificity-based overlap suppression replaces the generic-rule special case (§3.9).
14. Ignore file: value fingerprints (SHA-256 or HMAC), never auto-loaded. No baseline (§3.10).
15. `--confidence` filtering (§3.12).
16. Base64 tries 4 alphabets (§4.3).
17. Archives are expanded by default (depth 8) and identified by content (§5).
18. Report: a new JSON/JSONL schema (§6). `encodings`/`decode_depth` fields replace gitleaks'
    `decoded:*`/`decode-depth:*` tags. Value fingerprint. Entropy as `%#.3g`. A scan metadata block.
19. CLI flag set and exit codes (126 unknown flag, 80 parse error) (§6.6, §7).

## 10. Inferred items to verify first against the oracle

- §2.3: chunk boundaries are byte-identical to gitleaks' for regular files. Archive-member chunking
  depends on the decompressors' read sizes.
- §2.6.4: the exact hunk boundaries of the built-in diff on ambiguous edits. Port `editscript.go`
  and `content.go` literally, rather than using `git diff`.
- §3.4.1: the precise go-re2 behaviour on invalid UTF-8, beyond the observed example.
- §3.4.3: windowed search is equivalent to a whole-text search.
- §4.2: incremental re-tokenization on passes ≥ 2 is equivalent to a full re-tokenization.
- §8.4: expr-lang builtin edge cases (slice clamping, `max`/`min` with mixed int/float) as read from
  expr v1.17.8's `vm/runtime` and `builtin` packages.
