# guards: betterleaks' keyword windows and guards

`bleaks.guards` makes each rule's regex run only where betterleaks v2.0.3 runs it, on exactly the
same bytes (docs/PERF.md, proposal 2). betterleaks analyses every rule regex when it builds its
scanner (`compileRule`, `scan/scanner.go:1061-1107`). bleaks does not reimplement that analysis.
`tools/guards` runs betterleaks' own Go code on the default configuration and writes the result to
`table.blood`. The Blood runtime replays what the scanner does with the table for each fragment
and decode pass:

- `Table.collect` is the keyword dispatch (`scan/scanner.go:783-815`). For each keyword hit it runs
  the rule's assignment guard (`scan/assignment_guard.go`) or context guard (`scan/context_guard.go`,
  backward and forward guard DFAs over at most 512 bytes). It admits the rule when the guard accepts,
  and adds the hit's window (`regexspan.Windows.Add`, `internal/regexspan/plan.go:450-525`). Anchor
  hits place windows without admitting the rule.
- `Table.ranges` and `Table.search` are the window search of `detectFragmentWithRule`
  (`scan/scanner.go:841-851, 1157-1229`): required byte, exact and case-folded literals per window
  or for the whole fragment, and the literal guard for rules without a keyword plan. They return the
  ranges to search, or false when the rule's regex does not run.

Every check is a necessary condition for a match, and the ranges are betterleaks' own, so bleaks
finds what betterleaks finds and nothing more. `equivalence_tests.blood` checks this against
betterleaks' code (see Tests).

## API

```blood
let t = bleaks.guards.default_table()     // once; Table.agrees(...) before using it with a config
let sc = t.scratch()                       // per worker
let out = bleaks.guards.Ranges.new()       // per worker
// for each fragment and each decode pass, on that pass's text:
t.prepare(text, mut sc)                    // keyword hits (sc.hits) + Table.collect
for ri in 0..t.rules.len() {               // ascending index = betterleaks' candidate order
    if !t.ranges(ri, text, sc, mut out) { continue }
    for s in out.spans { /* run rule ri's regex on text[s.start..s.end], add s.start to offsets */ }
}
// component rules (searched whole, scan/scanner.go:1539-1543):
t.search(ri, text, [], mut out)
```

- `Table.rules[ri]`: `id`, `regex` and `source_keywords` (the configuration the analysis holds for),
  `has_regex`, `has_path`, `skip_report`. `Table.index(id)` maps a rule id to `ri`.
- `Table.agrees(ids, regexes, keywords, skip_report)` is true only when the configuration is the one
  the table was generated from. Pattern ids and the dispatch depend on every rule's keywords, so any
  other configuration must fall back to the keyword gate with whole-fragment runs. That is slower,
  never wrong.
- `Matcher` (`hits.blood`) reports keyword hits with positions in the order of betterleaks'
  `ahocorasick.Matcher.Visit`: by end offset, longer patterns first, ASCII case ignored, `ſ` and `K`
  read as `s` and `k`. `Windows.add` depends on that order. `detect/keywords.blood`'s `KeywordSet`
  only reports which keywords occur, so it cannot feed `collect`.

What the caller still does, as betterleaks does:

- A rule's path regex must match before its content regex runs (`scan/scanner.go:1148-1155`).
- Path-only rules (`has_regex == false`) are handled outside `ranges`.
- On decoded passes, skip ranges that overlap no segment decoded in this pass when the rule has no
  components (`skipUnchanged`, `scan/scanner.go:1205-1209`).

## How detect/ uses it

`detect/detector.blood` wires the table in:

1. `Detector.new` builds `default_table()` once and keeps it, with a map from config rule index to
   `Table.index(id)`, when `Table.agrees` holds for the loaded config (`Detector.uses_guards`).
   Any other configuration keeps the keyword gate and whole-fragment searches.
2. `mark_candidates`, on each pass: `t.prepare(current, mut sc)`, then `Scratch.marked(ri)` is the
   candidate set.
3. `rule_ranges` gives the rule matcher `t.ranges` (or `t.search(ri, current, [], mut out)` for
   components), minus `skipUnchanged` windows on decoded passes. `find_matches` searches each
   `current[s.start..s.end]` as its own haystack, so that `^`, `$` and `\b` see the window's edges
   as Go's `seg := currentRaw[span.Start:span.End]` does, then shifts the offsets by `s.start`.

## Regenerating

Run this after changing the default configuration or moving to another betterleaks version. It
needs Go 1.26 and a betterleaks v2.0.3 checkout (`BETTERLEAKS_SRC`, default `../betterleaks`):

```sh
tools/guards/gen.sh table > guards/table.blood
tools/guards/gen.sh fixture 100 /tmp/bleak-benchmark-corpora.noindex ../betterleaks/testdata > guards/testdata/equivalence.txt
```

`gen.sh` overlays `tools/guards/overlay/export.go` onto the scan package of the untouched betterleaks
tree, and `overlay/main.go` as `cmd/bleaksguards` (`go build -overlay`). The analysis, guard DFAs,
dispatch and window code that run are betterleaks' own. `gen.sh stats DIR...` prints the regex
input with and without windows and guards. Guard DFAs are stored as compact text (`dfa.blood`).
Identical DFAs are shared, which leaves 267 DFAs for 506 rules.

## Tests

- `guards_tests.blood` has 15 unit tests: window padding, clamping, merging, newline bounds,
  UTF-8 widening and the 256-window fallback; assignment guards; guard DFAs forward and backward
  (non-ASCII input, the 512-byte limit); required and case-folded literals; word matching with
  Unicode folds; hit order; context guards with plans and fallbacks; anchors, literal guards,
  path-only and component rules; and the default table.
- `equivalence_tests.blood` (`@tag("corpora")`) covers 3017 fragments: 400 files sampled from
  kubernetes, vscode, npm-packages and gitleaks-repo-dir, 110 files from betterleaks' testdata,
  and the 2507 test inputs of betterleaks' rules. For every fragment it checks the following
  against `guards/testdata/equivalence.txt`, which `BleaksSearches` (a copy of the scanner's
  dispatch and window code, run inside betterleaks) dumped:
  - the rules the keyword gate admits;
  - the rules that run and their exact ranges;
  - the matches bleaks' regexes find in those ranges.

  The rules' test inputs are not checked in, because they are full of realistic fake secrets.
  Generate them first:
  `tools/guards/gen.sh ruletests > /tmp/bleaks-guards-ruletests.txt && blood test guards --show-output`.

Result: all 3017 fragments match: 4394 rule searches with identical ranges and 3395 identical
matches. On this sample, running every keyword-admitted rule over the whole fragment would also
have found the same matches (0 differing pairs). The windows and guards change the cost, not the
result.

## What the windows and guards save

These figures come from `gen.sh stats`, which runs betterleaks' code on the plain pass with 100 KB
chunks. bleak's approach runs every rule a keyword admits over the whole fragment:

| corpus | MB | keyword-gate rule runs | MB searched | rules run | regex calls (windows) | MB searched | rule runs saved | text saved |
|---|---|---|---|---|---|---|---|---|
| kubernetes | 279.5 | 57,083 | 903.1 | 10,054 | 26,348 | 77.3 | 82.4% | 91.4% |
| vscode | 159.6 | 14,578 | 454.5 | 5,020 | 13,597 | 43.7 | 65.6% | 90.4% |
| npm-packages | 71.2 | 5,580 | 269.5 | 2,189 | 6,583 | 29.2 | 60.8% | 89.2% |
| gitleaks-repo-dir | 1.1 | 1,817 | 32.4 | 686 | 1,026 | 1.7 | 62.2% | 94.7% |
| many-tiny | 51.2 | 100,000 | 102.4 | 0 | 0 | 0.0 | 100% | 100% |
| huge-minified | 50.0 | 2,616 | 265.0 | 946 | 3,566 | 52.1 | 63.8% | 80.3% |

One regex call runs per window, so on minified or dense text there can be more calls than rule
runs, but each searches far less text.
