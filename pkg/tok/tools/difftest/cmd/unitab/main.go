// Prints, for every rune, the character classes the cl100k pre-tokenizer
// regex (as compiled by regexp2) assigns to it, as merged ranges.
package main

import (
	"fmt"
	"unicode"
	"unicode/utf8"

	"github.com/dlclark/regexp2"
)

func must(p string) *regexp2.Regexp { return regexp2.MustCompile(p, regexp2.None) }

func match(re *regexp2.Regexp, s string) bool {
	m, err := re.MatchString(s)
	if err != nil {
		panic(err)
	}
	return m
}

func main() {
	reL := must(`^\p{L}$`)
	reN := must(`^\p{N}$`)
	reS := must(`^\s$`)
	reC2 := must(`^[^\r\n\p{L}\p{N}]$`)
	reC4 := must(`^[^\s\p{L}\p{N}]$`)
	reCR := must(`^[\r\n]$`)
	letters := "stremvld"
	ci := map[byte]*regexp2.Regexp{}
	for i := 0; i < len(letters); i++ {
		ci[letters[i]] = must(`^(?i:` + string(letters[i]) + `)$`)
	}
	reApos := must(`^(?i:')$`)
	reSp := must(`^ $`)

	// class: bit0 L, bit1 N, bit2 S
	type rng struct{ lo, hi rune; c int }
	var out []rng
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue // cannot appear in a Go []rune converted from a string
		}
		s := string(r)
		if !utf8.ValidString(s) {
			panic(r)
		}
		c := 0
		L, N, S := match(reL, s), match(reN, s), match(reS, s)
		if L {
			c |= 1
		}
		if N {
			c |= 2
		}
		if S {
			c |= 4
		}
		if (L && N) || (L && S) || (N && S) {
			panic(fmt.Sprintf("overlap %x", r))
		}
		cr := r == '\r' || r == '\n'
		if match(reCR, s) != cr {
			panic(r)
		}
		if match(reC2, s) != (!cr && !L && !N) {
			panic(fmt.Sprintf("c2 %x", r))
		}
		if match(reC4, s) != (!S && !L && !N) {
			panic(fmt.Sprintf("c4 %x", r))
		}
		if match(reSp, s) != (r == ' ') {
			panic(r)
		}
		if match(reApos, s) != (r == '\'') {
			fmt.Printf("APOS %x\n", r)
		}
		for i := 0; i < len(letters); i++ {
			l := rune(letters[i])
			want := r == l || r == unicode.ToUpper(l)
			if match(ci[letters[i]], s) != want {
				fmt.Printf("CI %c %x\n", l, r)
			}
		}
		if r >= 0x80 {
			lr := unicode.ToLower(r)
			if lr < 0x80 {
				fmt.Printf("LOWER %x %x\n", r, lr)
			}
		}
		if c != 0 && len(out) > 0 && out[len(out)-1].c == c && out[len(out)-1].hi == r-1 {
			out[len(out)-1].hi = r
		} else if c != 0 {
			out = append(out, rng{r, r, c})
		}
	}
	fmt.Printf("RANGES %d\n", len(out))
	for _, x := range out {
		fmt.Printf("R %x %x %d\n", x.lo, x.hi, x.c)
	}
}
