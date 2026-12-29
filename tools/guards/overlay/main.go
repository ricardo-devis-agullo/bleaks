// Command bleaksguards is overlaid into an unmodified betterleaks v2.0.3 tree as
// cmd/bleaksguards by bleaks' tools/guards/gen.sh. It is not part of betterleaks.
//
//	bleaksguards table                        Blood source of guards/table.blood
//	bleaksguards fixture N CORPORA TESTDATA   equivalence fixture (guards/testdata/equivalence.txt)
//	bleaksguards ruletests                    the rules' test inputs the fixture refers to
//	bleaksguards stats DIR...                 regex input with and without windows and guards
package main

import (
	"bufio"
	"fmt"
	"hash/fnv"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/regexspan"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
	_ "github.com/betterleaks/betterleaks/v2/rules"
	"github.com/betterleaks/betterleaks/v2/scan"
)

func main() {
	if len(os.Args) < 2 {
		fail("usage: bleaksguards table | fixture N CORPORA TESTDATA | stats DIR...")
	}
	cfg, err := config.Default()
	check(err)
	s, err := scan.New(cfg)
	check(err)
	out := bufio.NewWriterSize(os.Stdout, 1<<20)
	defer out.Flush()
	switch os.Args[1] {
	case "table":
		emitTable(out, s.BleaksExport())
	case "fixture":
		if len(os.Args) != 5 {
			fail("usage: bleaksguards fixture N CORPORA TESTDATA")
		}
		n, err := strconv.Atoi(os.Args[2])
		check(err)
		emitFixture(out, s, n, os.Args[3], os.Args[4])
	case "stats":
		emitStats(out, s, os.Args[2:])
	case "ruletests":
		// One record per input: "name length\n", the input's bytes, "\n".
		for _, f := range ruleTestFragments() {
			fmt.Fprintf(out, "%s %d\n%s\n", f.name, len(f.text), f.text)
		}
	default:
		fail("unknown command " + os.Args[1])
	}
}

func check(err error) {
	if err != nil {
		fail(err.Error())
	}
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "bleaksguards:", msg)
	os.Exit(2)
}

// quote writes s as a Blood string literal.
func quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '$':
			b.WriteString(`$$`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r >= 0x7f:
			fmt.Fprintf(&b, `\u{%x}`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func quoteList(xs []string) string {
	parts := make([]string, len(xs))
	for i, x := range xs {
		parts[i] = quote(x)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func intList(xs []int) string {
	parts := make([]string, len(xs))
	for i, x := range xs {
		parts[i] = strconv.Itoa(x)
		if i == 0 {
			parts[i] += "u32"
		}
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func plan(p *regexspan.Plan) string {
	if p == nil {
		return ".None"
	}
	return fmt.Sprintf(".Some(Plan { before: %d, before_newlines: %d, after: %d, newlines: %d })",
		p.Before, p.BeforeNewlines, p.After, p.Newlines)
}

func byteSet(set [128]bool) string {
	var lo, hi uint64
	for b, ok := range set {
		if !ok {
			continue
		}
		if b < 64 {
			lo |= 1 << b
		} else {
			hi |= 1 << (b - 64)
		}
	}
	return fmt.Sprintf("ByteSet { lo: 0x%x, hi: 0x%x }", lo, hi)
}

// digit encodes 0..63 as one character of '0'..'o', none of which needs escaping in a raw string.
func digit(v int) byte {
	if v < 0 || v >= 64 {
		panic("digit out of range")
	}
	return byte('0' + v)
}

type dfaTable struct {
	ids  map[string]int
	defs []string
}

// add returns the index of d in the table's DFA list, sharing identical DFAs.
func (t *dfaTable) add(d *scan.BleaksDFA) string {
	if d == nil {
		return ".None"
	}
	if d.Stride > 64 {
		panic("guard DFA has more than 64 byte classes")
	}
	var classes, next, accept strings.Builder
	for _, c := range d.Classes {
		classes.WriteByte(digit(int(c)))
	}
	for _, s := range d.Next {
		if s >= 4096 {
			panic("guard DFA state out of range")
		}
		next.WriteByte(digit(int(s) / 64))
		next.WriteByte(digit(int(s) % 64))
	}
	for _, a := range d.Accept {
		if a {
			accept.WriteByte('1')
		} else {
			accept.WriteByte('0')
		}
	}
	def := fmt.Sprintf("Dfa { classes: r#\"%s\"#, stride: %d, next: r#\"%s\"#, accept: \"%s\", start: %d }",
		classes.String(), d.Stride, next.String(), accept.String(), d.Start)
	if id, ok := t.ids[def]; ok {
		return fmt.Sprintf(".Some(%d)", id)
	}
	id := len(t.defs)
	t.ids[def] = id
	t.defs = append(t.defs, def)
	return fmt.Sprintf(".Some(%d)", id)
}

func context(w *bufio.Writer, dfas *dfaTable, g *scan.BleaksContext, indent string) {
	fmt.Fprintf(w, "ContextGuard {\n%s    has_plans: %v,\n%s    branches: [\n", indent, g.HasPlans, indent)
	for _, b := range g.Branches {
		fmt.Fprintf(w, "%s        Branch { words: %s, patterns: %s, before: %s, after: %s, plan: %s },\n",
			indent, quoteList(b.Words), intList(b.Patterns), dfas.add(b.Before), dfas.add(b.After), plan(b.Plan))
	}
	fmt.Fprintf(w, "%s    ],\n%s}", indent, indent)
}

func emitTable(w *bufio.Writer, t scan.BleaksTable) {
	dfas := &dfaTable{ids: map[string]int{}}
	fmt.Fprint(w, `namespace bleaks.guards

// Generated by tools/guards/gen.sh from betterleaks v2.0.3's own analysis of its default
// configuration (scan.New -> compileRule, scan/scanner.go:1061-1107); do not edit by hand.
// Rules are in betterleaks' candidate order (specificity descending, then config order).

`)
	fmt.Fprintf(w, "/// betterleaks' Aho-Corasick keyword patterns, by pattern id (`scan/scanner.go:288-300`).\n")
	fmt.Fprintf(w, "priv fn default_patterns() -> Vec<str> {\n    [\n")
	for _, p := range t.Patterns {
		fmt.Fprintf(w, "        %s,\n", quote(p))
	}
	fmt.Fprintf(w, "    ]\n}\n\n")
	fmt.Fprintf(w, "/// The guards and windows of betterleaks v2.0.3's default configuration.\npub fn default_table() -> Table {\n")
	fmt.Fprintf(w, "    let rules: Vec<Rule> = []\n")
	for i := range t.Rules {
		fmt.Fprintf(w, "    rules.push(rule_%d())\n", i)
	}
	fmt.Fprintf(w, "    Table.new(default_patterns(), move rules, default_dfas())\n}\n")
	for i, r := range t.Rules {
		fmt.Fprintf(w, "\n/// `%s`\npriv fn rule_%d() -> Rule {\n    Rule {\n        id: %s,\n        regex: %s,\n", strings.ReplaceAll(r.ID, "`", "'"), i, quote(r.ID), quote(r.Regex))
		if len(r.SourceKeywords) > 0 {
			fmt.Fprintf(w, "        source_keywords: %s,\n", quoteList(r.SourceKeywords))
		}
		if r.SkipReport {
			fmt.Fprintf(w, "        skip_report: true,\n")
		}
		if !r.HasRegex {
			fmt.Fprintf(w, "        has_regex: false,\n")
		}
		if r.HasPath {
			fmt.Fprintf(w, "        has_path: true,\n")
		}
		if len(r.Keywords) > 0 {
			fmt.Fprintf(w, "        keywords: %s,\n", intList(r.Keywords))
		}
		if len(r.Anchors) > 0 {
			fmt.Fprintf(w, "        anchors: %s,\n", intList(r.Anchors))
		}
		switch {
		case r.Assign != nil:
			a := r.Assign
			fmt.Fprintf(w, "        guard: .Assign,\n        assign: AssignGuard {\n            identifier: %s,\n            identifier_max: %d,\n            padding: %s,\n            padding_max: %d,\n            operator: %s,\n        },\n",
				byteSet(a.Identifier), a.IdentifierMax, byteSet(a.Padding), a.PaddingMax, byteSet(a.Operator))
		case r.Context != nil:
			fmt.Fprintf(w, "        guard: .Context,\n        context: ")
			context(w, dfas, r.Context, "        ")
			fmt.Fprintf(w, ",\n")
		}
		if r.AnchorGuard != nil {
			fmt.Fprintf(w, "        anchor_guard: ")
			context(w, dfas, r.AnchorGuard, "        ")
			fmt.Fprintf(w, ",\n")
		}
		if r.Span != nil {
			fmt.Fprintf(w, "        span: %s,\n", plan(r.Span))
		}
		if r.RequiredByte != 0 {
			fmt.Fprintf(w, "        required_byte: %d,\n", r.RequiredByte)
		}
		if len(r.RequiredExact) > 0 {
			fmt.Fprintf(w, "        required_exact: %s,\n", quoteList(r.RequiredExact))
		}
		if len(r.RequiredFolded) > 0 {
			fmt.Fprintf(w, "        required_folded: %s,\n", quoteList(r.RequiredFolded))
		}
		if l := r.Literal; l != nil {
			fmt.Fprintf(w, "        literal: LiteralGuard { lit: %s, before: %s, after: %s, plan: %s },\n",
				quote(l.Lit), dfas.add(l.Before), dfas.add(l.After), plan(l.Plan))
		}
		fmt.Fprintf(w, "    }\n}\n")
	}
	fmt.Fprintf(w, "\n/// Guard DFAs (`compileGuardDFA`), shared by index. One character per byte class, two per\n")
	fmt.Fprintf(w, "/// transition (`(c0 - 48) * 64 + (c1 - 48)`), `1` for an accepting state.\n")
	fmt.Fprintf(w, "priv fn default_dfas() -> Vec<Dfa> {\n    [\n")
	for _, d := range dfas.defs {
		fmt.Fprintf(w, "        %s,\n", d)
	}
	fmt.Fprintf(w, "    ]\n}\n")
	fmt.Fprintf(os.Stderr, "bleaksguards: %d rules, %d patterns, %d distinct guard DFAs\n", len(t.Rules), len(t.Patterns), len(dfas.defs))
}

type fragment struct {
	name string
	text string
}

// sampleFiles takes up to n UTF-8 text files spread evenly over root, in lexical walk order.
// A file longer than 100 KB contributes its first 100 KB, cut after the last newline.
func sampleFiles(root, alias string, n int) []fragment {
	var paths []string
	check(filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		if strings.ContainsAny(rel, " \t\n\\") || !isPrintableASCII(rel) {
			return nil
		}
		if info, err := d.Info(); err == nil && info.Size() > 0 && info.Size() <= 4<<20 {
			paths = append(paths, rel)
		}
		return nil
	}))
	var out []fragment
	step := 1
	if n > 0 && len(paths) > n {
		step = len(paths) / n
	}
	for i := 0; i < len(paths) && (n <= 0 || len(out) < n); i += step {
		// Take the next readable text file at or after the sample point.
		for j := i; j < len(paths) && j < i+step; j++ {
			data, err := os.ReadFile(filepath.Join(root, paths[j]))
			check(err)
			text := string(data)
			if len(text) > 100000 {
				cut := strings.LastIndexByte(text[:100000], '\n')
				if cut < 0 {
					continue
				}
				text = text[:cut+1]
			}
			if !utf8.ValidString(text) || strings.IndexByte(text, 0) >= 0 {
				continue
			}
			out = append(out, fragment{name: alias + "/" + paths[j], text: text})
			break
		}
	}
	return out
}

// ruleTestFragments returns the test inputs of the rules the default configuration is rendered
// from (rules/*.go, through rulebuilder), named ruletests/<rule id>/<index>. They are not
// checked in to bleaks: they are full of realistic fake secrets. Inputs that are not UTF-8 are
// left out.
func ruleTestFragments() []fragment {
	cfg, err := rulebuilder.Config()
	check(err)
	var out []fragment
	for _, r := range cfg.Rules {
		for i, t := range r.Tests {
			if utf8.ValidString(t.Input) && isPrintableASCII(r.ID) {
				out = append(out, fragment{name: fmt.Sprintf("ruletests/%s/%d", r.ID, i), text: t.Input})
			}
		}
	}
	return out
}

func isPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func fnv64(s string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(s))
	return h.Sum64()
}

func spans(xs []regexspan.Span) string {
	parts := make([]string, len(xs))
	for i, x := range xs {
		parts[i] = fmt.Sprintf("%d-%d", x.Start, x.End)
	}
	return strings.Join(parts, ",")
}

func pairs(xs [][2]int) string {
	if len(xs) == 0 {
		return "-"
	}
	parts := make([]string, len(xs))
	for i, x := range xs {
		parts[i] = fmt.Sprintf("%d-%d", x[0], x[1])
	}
	return strings.Join(parts, ",")
}

func equalPairs(a, b [][2]int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func emitFixture(w *bufio.Writer, s *scan.Scanner, n int, corpora, testdata string) {
	var frags []fragment
	for _, c := range []string{"kubernetes", "vscode", "npm-packages", "gitleaks-repo-dir"} {
		frags = append(frags, sampleFiles(filepath.Join(corpora, c), "corpora/"+c, n)...)
	}
	frags = append(frags, sampleFiles(testdata, "testdata", 0)...)
	frags = append(frags, ruleTestFragments()...)
	ids := s.BleaksExport().Rules
	fmt.Fprintf(w, "# bleaks guards equivalence fixture: betterleaks v2.0.3's regex input and matches per rule.\n")
	fmt.Fprintf(w, "# Generated by `tools/guards/gen.sh fixture %d ...`; do not edit by hand.\n", n)
	fmt.Fprintf(w, "# F path bytes fnv64a | E eligible-rules | S rule-id ranges matches\n")
	differ, searched, matches := 0, 0, 0
	for _, f := range frags {
		searches, eligible := s.BleaksSearches(f.text, true)
		fmt.Fprintf(w, "F %s %d %016x\nE %d\n", f.name, len(f.text), fnv64(f.text), len(eligible))
		byRule := map[int][][2]int{}
		for _, x := range searches {
			fmt.Fprintf(w, "S %s %s %s\n", ids[x.Rule].ID, spans(x.Ranges), pairs(x.Matches))
			byRule[x.Rule] = x.Matches
			searched++
			matches += len(x.Matches)
		}
		// How often would a whole-fragment run (bleak's) disagree with betterleaks?
		for _, r := range eligible {
			if !equalPairs(s.BleaksWholeMatches(r, f.text), byRule[r]) {
				differ++
				fmt.Fprintf(os.Stderr, "whole-fragment matches differ: %s %s\n", f.name, ids[r].ID)
			}
		}
	}
	fmt.Fprintf(os.Stderr, "bleaksguards: %d fragments, %d rule searches, %d matches, %d (fragment, rule) pairs where whole-fragment matches differ\n",
		len(frags), searched, matches, differ)
}

type tally struct {
	files, fragments, bytes              int
	eligibleRuns, eligibleBytes          int
	rulesSearched, rangeRuns, rangeBytes int
}

func emitStats(w *bufio.Writer, s *scan.Scanner, roots []string) {
	fmt.Fprintf(w, "| corpus | files | fragments | MB | keyword-gate runs | keyword-gate MB | rules run | regex calls | regex MB | runs saved | bytes saved |\n")
	fmt.Fprintf(w, "|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, root := range roots {
		var t tally
		var names []string
		check(filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.Type().IsRegular() {
				names = append(names, path)
			}
			return nil
		}))
		sort.Strings(names)
		for _, path := range names {
			data, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			t.files++
			for _, text := range chunks(string(data)) {
				t.fragments++
				t.bytes += len(text)
				searches, eligible := s.BleaksSearches(text, false)
				t.eligibleRuns += len(eligible)
				t.eligibleBytes += len(eligible) * len(text)
				t.rulesSearched += len(searches)
				for _, x := range searches {
					t.rangeRuns += len(x.Ranges)
					for _, r := range x.Ranges {
						t.rangeBytes += r.End - r.Start
					}
				}
			}
		}
		mb := func(b int) string { return fmt.Sprintf("%.1f", float64(b)/1e6) }
		pct := func(a, b int) string {
			if b == 0 {
				return "-"
			}
			return fmt.Sprintf("%.1f%%", 100*(1-float64(a)/float64(b)))
		}
		fmt.Fprintf(w, "| %s | %d | %d | %s | %d | %s | %d | %d | %s | %s | %s |\n", filepath.Base(root), t.files, t.fragments, mb(t.bytes),
			t.eligibleRuns, mb(t.eligibleBytes), t.rulesSearched, t.rangeRuns, mb(t.rangeBytes),
			pct(t.rangeRuns, t.eligibleRuns), pct(t.rangeBytes, t.eligibleBytes))
		w.Flush()
	}
}

// chunks splits text into fragments of about 100 KB that end after a newline, like the
// filesystem source's chunked reads (an approximation; only the statistics use it).
func chunks(text string) []string {
	var out []string
	for len(text) > 100000 {
		cut := strings.IndexByte(text[100000:], '\n')
		if cut < 0 || cut > 25000 {
			cut = 0
		} else {
			cut++
		}
		out = append(out, text[:100000+cut])
		text = text[100000+cut:]
	}
	if len(text) > 0 {
		out = append(out, text)
	}
	return out
}
