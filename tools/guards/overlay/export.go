package scan

// This file is not part of betterleaks. bleaks' tools/guards/gen.sh overlays it onto the scan
// package of an unmodified betterleaks v2.0.3 tree (go -overlay), so the analysis below is
// betterleaks' own: compileRule (scan/scanner.go:1061-1107) with inferAssignmentGuard,
// inferContextGuard, regexspan.Compile, compilePrefixWindows, compileLiteralWindows and
// inferLiteralGuard, and the guard DFAs of compileGuardDFA. BleaksExport reads what New built;
// BleaksSearches mirrors the keyword dispatch and window search of detectWithScratch and
// detectFragmentWithRule so bleaks can test its Blood runtime against it.

import (
	"sort"
	"strings"

	"github.com/betterleaks/betterleaks/v2/internal/regexspan"
)

// BleaksDFA is a compiled guardDFA (scan/context_guard.go:614-620). A nil *BleaksDFA leaves its
// side unconstrained, as a nil lazyGuardDFA or a DFA that did not fit does.
type BleaksDFA struct {
	Classes [128]uint8
	Stride  int
	Next    []uint16
	Accept  []bool
	Start   uint16
}

type BleaksBranch struct {
	Words         []string
	Patterns      []int
	Before, After *BleaksDFA
	Plan          *regexspan.Plan
}

type BleaksContext struct {
	HasPlans bool
	Branches []BleaksBranch
}

type BleaksAssign struct {
	Identifier, Padding, Operator [128]bool
	IdentifierMax, PaddingMax     int
}

type BleaksLiteral struct {
	Lit           string
	Before, After *BleaksDFA
	Plan          *regexspan.Plan
}

type BleaksRule struct {
	ID             string
	Regex          string
	SourceKeywords []string
	SkipReport     bool
	HasRegex       bool
	HasPath        bool
	Keywords       []int // Aho-Corasick pattern IDs that admit the rule (keywordRuleIndexes)
	Anchors        []int // pattern IDs that only locate windows (anchorRuleIndexes)
	Assign         *BleaksAssign
	Context        *BleaksContext
	AnchorGuard    *BleaksContext
	Span           *regexspan.Plan
	SearchAnchors  []string
	RequiredByte   byte
	RequiredExact  []string
	RequiredFolded []string
	Literal        *BleaksLiteral
}

// BleaksTable lists rules in rulesBySpecificity order, the scanner's candidate order.
type BleaksTable struct {
	Patterns []string
	Rules    []BleaksRule
}

func bleaksDFA(l *lazyGuardDFA) *BleaksDFA {
	if l == nil {
		return nil
	}
	d := l.get()
	if d == nil {
		return nil
	}
	return &BleaksDFA{Classes: d.classes, Stride: d.stride, Next: d.next, Accept: d.accept, Start: d.start}
}

func bleaksContext(g *contextGuard) *BleaksContext {
	if g == nil {
		return nil
	}
	out := &BleaksContext{HasPlans: g.hasPlans}
	for i := range g.branches {
		b := &g.branches[i]
		out.Branches = append(out.Branches, BleaksBranch{
			Words: b.words, Patterns: b.patternIDs,
			Before: bleaksDFA(b.before), After: bleaksDFA(b.after), Plan: b.plan,
		})
	}
	return out
}

// bleaksPatterns rebuilds New's sorted keyword list (scan/scanner.go:256-300); pattern IDs are
// its indexes.
func (s *Scanner) bleaksPatterns() []string {
	seen := map[string]bool{}
	for _, rule := range s.rulesBySpecificity {
		if rule.rule.SkipReport || len(rule.rule.Keywords) == 0 {
			continue
		}
		for _, a := range rule.searchAnchors {
			seen[strings.ToLower(a)] = true
		}
		for _, k := range rule.rule.Keywords {
			seen[strings.ToLower(k)] = true
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// BleaksExport returns the scanner's rule analysis.
func (s *Scanner) BleaksExport() BleaksTable {
	t := BleaksTable{Patterns: s.bleaksPatterns()}
	if len(t.Patterns) != len(s.keywordRuleIndexes) {
		panic("pattern list does not match the scanner's keyword dispatch")
	}
	t.Rules = make([]BleaksRule, len(s.rulesBySpecificity))
	for pid, rules := range s.keywordRuleIndexes {
		for _, ri := range rules {
			t.Rules[ri].Keywords = append(t.Rules[ri].Keywords, pid)
		}
	}
	for pid, rules := range s.anchorRuleIndexes {
		for _, ri := range rules {
			t.Rules[ri].Anchors = append(t.Rules[ri].Anchors, pid)
		}
	}
	for i := range s.rulesBySpecificity {
		r := &s.rulesBySpecificity[i]
		out := &t.Rules[i]
		out.ID = r.rule.ID
		out.Regex = r.rule.Regex
		out.SourceKeywords = r.rule.Keywords
		out.SkipReport = r.rule.SkipReport
		out.HasRegex = r.regex != nil
		out.HasPath = r.path != nil
		switch g := r.guard.(type) {
		case *assignmentGuard:
			out.Assign = &BleaksAssign{
				Identifier: g.identifier, Padding: g.padding, Operator: g.operator,
				IdentifierMax: g.identifierMax, PaddingMax: g.paddingMax,
			}
		case *contextGuard:
			out.Context = bleaksContext(g)
		case nil:
		default:
			panic("unknown keyword guard")
		}
		out.AnchorGuard = bleaksContext(r.anchorGuard)
		out.Span = r.span
		out.SearchAnchors = r.searchAnchors
		out.RequiredByte = r.requiredByte
		out.RequiredExact = r.requiredExact
		out.RequiredFolded = r.requiredFolded
		if lg := r.literalGuard; lg != nil {
			out.Literal = &BleaksLiteral{Lit: lg.lit, Before: bleaksDFA(lg.before), After: bleaksDFA(lg.after), Plan: lg.plan}
		}
	}
	return t
}

// BleaksSearch is one rule's regex input for one fragment: the byte ranges it searches, and the
// matches (full-match offsets in the fragment) its regex finds there.
type BleaksSearch struct {
	Rule    int
	Ranges  []regexspan.Span
	Matches [][2]int
}

// BleaksSearches runs the plain pass of detectWithScratch on raw (no path attribute, no decoding):
// the keyword dispatch of scan/scanner.go:783-815 and the candidate loop of 827-851, then the
// window search of detectFragmentWithRule (1157-1229). Rules without a regex (path-only) are
// left out; path regexes are not checked. eligible counts the rules with a regex that the
// keyword gate alone admits (a keyword occurs, or the rule has none), the regex runs bleak makes.
func (s *Scanner) BleaksSearches(raw string, withMatches bool) (searches []BleaksSearch, eligible []int) {
	candidates := s.candidatePool.Get().(*ruleCandidates)
	defer func() {
		candidates.reset()
		s.candidatePool.Put(candidates)
	}()
	admitted := make([]bool, len(s.rulesBySpecificity))
	currentRaw := raw
	// Copied from scan/scanner.go:783-815.
	s.keywordMatcher.Visit(currentRaw, func(patternID, start, end int) bool {
		for _, ruleIndex := range s.keywordRuleIndexes[patternID] {
			admitted[ruleIndex] = true
			rule := &s.rulesBySpecificity[ruleIndex]
			if cg, ok := rule.guard.(*contextGuard); ok && rule.searchAnchors == nil {
				if cg.addWindows(patternID, currentRaw, start, end, candidates, ruleIndex, rule.span) {
					candidates.mark(ruleIndex)
				}
				continue
			}
			if rule.guard == nil || rule.guard.possible(currentRaw, start, end) {
				candidates.mark(ruleIndex)
			} else if rule.guard.narrowsWindows() {
				continue
			}
			if rule.span != nil && rule.searchAnchors == nil {
				candidates.addWindow(ruleIndex, currentRaw, start, end, rule.span)
			}
		}
		for _, ruleIndex := range s.anchorRuleIndexes[patternID] {
			rule := &s.rulesBySpecificity[ruleIndex]
			if rule.anchorGuard != nil {
				rule.anchorGuard.addWindows(patternID, currentRaw, start, end, candidates, ruleIndex, rule.span)
			} else {
				candidates.addWindow(ruleIndex, currentRaw, start, end, rule.span)
			}
		}
		return true
	})
	for _, ruleIndex := range s.noKeywordIndexes {
		candidates.mark(ruleIndex)
		admitted[ruleIndex] = true
	}
	for i, ok := range admitted {
		if ok && s.rulesBySpecificity[i].regex != nil {
			eligible = append(eligible, i)
		}
	}
	for ruleIndex := range candidates.indexes {
		rule := &s.rulesBySpecificity[ruleIndex]
		if rule.regex == nil {
			continue
		}
		if len(rule.searchAnchors) > 0 && len(candidates.windows[ruleIndex].Spans) == 0 {
			continue
		}
		ranges := bleaksRanges(rule, currentRaw, candidates.windows[ruleIndex].Spans)
		if ranges == nil {
			continue
		}
		search := BleaksSearch{Rule: ruleIndex, Ranges: ranges}
		if withMatches {
			if err := rule.regex.Compile(); err != nil {
				panic(err)
			}
			for _, span := range ranges {
				for _, m := range rule.regex.FindAllStringIndex(currentRaw[span.Start:span.End], -1) {
					search.Matches = append(search.Matches, [2]int{m[0] + span.Start, m[1] + span.Start})
				}
			}
		}
		searches = append(searches, search)
	}
	return searches, eligible
}

// BleaksWholeMatches is the regex run bleak makes: the rule's regex over the whole fragment.
func (s *Scanner) BleaksWholeMatches(rule int, raw string) [][2]int {
	r := &s.rulesBySpecificity[rule]
	if err := r.regex.Compile(); err != nil {
		panic(err)
	}
	var out [][2]int
	for _, m := range r.regex.FindAllStringIndex(raw, -1) {
		out = append(out, [2]int{m[0], m[1]})
	}
	return out
}

// bleaksRanges is the part of detectFragmentWithRule (scan/scanner.go:1157-1229) that decides
// where the regex runs. It returns nil when the regex does not run.
func bleaksRanges(r *compiledRule, currentRaw string, spans []regexspan.Span) []regexspan.Span {
	hasRequirements := func(raw string) bool {
		if r.requiredByte != 0 && strings.IndexByte(raw, r.requiredByte) < 0 {
			return false
		}
		for _, lit := range r.requiredExact {
			if !strings.Contains(raw, lit) {
				return false
			}
		}
		for _, lit := range r.requiredFolded {
			if !regexspan.ContainsFoldASCII(raw, lit) {
				return false
			}
		}
		return true
	}
	var localWindows regexspan.Windows
	if len(spans) == 0 {
		if !hasRequirements(currentRaw) {
			return nil
		}
		if r.literalGuard != nil {
			if r.literalGuard.plan != nil {
				r.literalGuard.collectWindows(currentRaw, &localWindows)
				if len(localWindows.Spans) == 0 {
					return nil
				}
				spans = localWindows.Spans
			} else if !r.literalGuard.possible(currentRaw) {
				return nil
			}
		}
	}
	if len(spans) == 0 {
		return []regexspan.Span{{Start: 0, End: len(currentRaw)}}
	}
	var out []regexspan.Span
	for _, span := range spans {
		if !hasRequirements(currentRaw[span.Start:span.End]) {
			continue
		}
		out = append(out, span)
	}
	if out == nil {
		return nil
	}
	return out
}
