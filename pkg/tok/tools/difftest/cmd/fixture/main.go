// Prints betterleaks v2.0.3 tokenizer results for a deterministic corpus.
// One line per case, tab separated:
//
//	hex(input) count ratio_bits(hex) failsTokenEfficiency containsWord4 containsWord5
package main

import (
	"bufio"
	"compress/gzip"
	"bytes"
	"encoding/hex"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"strings"
	"sync"

	"tokdiff/tokenizer"
	"tokdiff/words"

)


// Copied verbatim from internal/exprruntime/bindings_filter.go (v2.0.3).
var newlineReplacerOnce = sync.OnceValue(func() *strings.Replacer {
	return strings.NewReplacer("\n", "", "\r", "")
})

func calculateTokenRatio(counter *tokenizer.Counter, secret string) (string, float64, bool) {
	analyzed := secret
	if len(analyzed) < 20 && strings.ContainsAny(analyzed, "\n\r") {
		analyzed = newlineReplacerOnce().Replace(analyzed)
	}
	tokenCount := counter.Count(analyzed)
	if tokenCount == 0 {
		return analyzed, 0, false
	}
	return analyzed, float64(len(analyzed)) / float64(tokenCount), true
}

func failsTokenEfficiency(counter *tokenizer.Counter, secret string) bool {
	analyzed, ratio, ok := calculateTokenRatio(counter, secret)
	if !ok {
		return false
	}
	if words.ContainsWord(analyzed, 5) {
		return true
	}
	threshold := 2.5
	if len(analyzed) < 12 {
		threshold = 2.1
		if !words.ContainsWord(analyzed, 4) {
			threshold = 2.5
		}
	}
	return ratio >= threshold
}

func tokenRatio(counter *tokenizer.Counter, secret string) float64 {
	_, ratio, _ := calculateTokenRatio(counter, secret)
	return ratio
}

var rng = rand.New(rand.NewPCG(0xb100d, 0x70c))

func pick(alpha []rune, n int) string {
	v := make([]rune, n)
	for i := range v {
		v[i] = alpha[rng.IntN(len(alpha))]
	}
	return string(v)
}

func main() {
	counter, err := tokenizer.New()
	if err != nil {
		panic(err)
	}
	var dict []string
	wordsGz, err := os.ReadFile("/tmp/tokdiff/words/words.txt.gz")
	if err != nil {
		panic(err)
	}
	gz, _ := gzip.NewReader(bytes.NewReader(wordsGz))
	sc := bufio.NewScanner(gz)
	for sc.Scan() {
		if sc.Text() != "" {
			dict = append(dict, sc.Text())
		}
	}

	var in []string
	add := func(s ...string) { in = append(in, s...) }
	add("", "MIGRATE_HELM_2TO3", "linkedinX9qB2mK7pR4zT8", "this-is-a-long-readable-placeholder-value",
		"ghp_aB3dE5fG7hI9jK1mN3pQ5rS7tU9vW1xY3zA5", "line one\r\nline two\n\nline three", "<|endoftext|>",
		"こんにちは世界", "🔐 secrets café", strings.Repeat("a", 1000), "a", " ", "\n", "\r\n", "  ", " \n ",
		"password", "PASSWORD", "xxPaSsWoRdxx", "pass", "word", "aba", "\u212Aitten", "\u0130nfo", "KİTTEN",
		"it's", "IT'S", "we're", "THEY'RE", "I'VE", "I'M", "WE'LL", "HE'D", "'re'", "'x", "'", "''s",
		"12345678901", "１２３", "٣٤٥٦", "x\u00a0y", "a\u2028b", "a\u0085b", "a\u3000\u3000b", "\t\tfoo", "foo\t\t",
		"short\npass", "secret\r\nvalue12", "abc\ndefghijklmnopqrstuvwxyz", strings.Repeat(" ", 200),
		strings.Repeat("ab12", 50), strings.Repeat("🔐", 40), "\xff", "\xc3", "a\xe2\x82b", "\xed\xa0\x80x",
		"\xf4\x90\x80\x80", "\xc0\xaf", "AKIAIOSFODNN7EXAMPLE", "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789",
		"xoxb-" + "123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx", "-----BEGIN RSA PRIVATE KEY-----")

	// betterleaks' own compatibility corpus (internal/tokenizer/tokenizer_test.go).
	{
		random := rand.New(rand.NewPCG(0x5eed, 0xc0ffee))
		alphabet := []rune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-./:+ =\r\n世界🔐é")
		for range 2_000 {
			length := random.IntN(128)
			value := make([]rune, length)
			for i := range value {
				value[i] = alphabet[random.IntN(len(alphabet))]
			}
			add(string(value))
		}
	}

	b64 := []rune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
	b64url := []rune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
	hexa := []rune("0123456789abcdef")
	hexA := []rune("0123456789ABCDEF")
	alnum := []rune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
	lower := []rune("abcdefghijklmnopqrstuvwxyz")
	for range 400 {
		s := pick(b64, 4+rng.IntN(120))
		if rng.IntN(3) == 0 {
			s += strings.Repeat("=", rng.IntN(3))
		}
		add(s)
	}
	for range 200 {
		add(pick(b64url, 8+rng.IntN(90)))
	}
	for range 300 {
		if rng.IntN(2) == 0 {
			add(pick(hexa, 4+rng.IntN(70)))
		} else {
			add(pick(hexA, 4+rng.IntN(70)))
		}
	}
	for range 400 {
		add(pick(alnum, 3+rng.IntN(60)))
	}
	prefixes := []string{"ghp_", "gho_", "github_pat_", "sk-", "sk_live_", "pk_test_", "AKIA", "xoxb-", "glpat-", "AIza", "npm_", "dop_v1_", "hf_", "SG.", "shpat_"}
	for range 300 {
		add(prefixes[rng.IntN(len(prefixes))] + pick(alnum, 10+rng.IntN(50)))
	}
	for range 200 {
		add(pick(lower, 1+rng.IntN(30)))
	}

	word := func() string { return dict[rng.IntN(len(dict))] }
	seps := []string{"", "_", "-", ".", " ", "/", ":", "=", "  ", "\t", "\n"}
	for range 500 {
		n := 1 + rng.IntN(5)
		parts := make([]string, n)
		for i := range parts {
			w := word()
			switch rng.IntN(4) {
			case 1:
				w = strings.ToUpper(w)
			case 2:
				w = strings.ToUpper(w[:1]) + w[1:]
			}
			parts[i] = w
		}
		s := strings.Join(parts, seps[rng.IntN(len(seps))])
		if rng.IntN(3) == 0 {
			s += pick(alnum, rng.IntN(12))
		}
		if rng.IntN(4) == 0 {
			s = pick(alnum, rng.IntN(8)) + s
		}
		add(s)
	}
	idents := []string{"getUserById", "MAX_RETRY_COUNT", "my-service.config", "os.path.join", "src/main/java/App.java",
		"https://example.com/api/v1/users?id=42&token=abc", "user@example.com", "${DB_PASSWORD}", "{{ .Values.secret }}",
		"process.env.API_KEY", "fn main() { println!(\"hi\"); }", "SELECT * FROM users WHERE id = 1;", "<div class=\"x\">",
		"func (c *Counter) Count(text string) int {", "#!/usr/bin/env bash", "C:\\Users\\Admin\\secrets.txt"}
	add(idents...)
	for range 300 {
		n := 1 + rng.IntN(4)
		var b strings.Builder
		for i := 0; i < n; i++ {
			w := word()
			switch rng.IntN(3) {
			case 0:
				if i > 0 {
					w = strings.ToUpper(w[:1]) + w[1:]
				}
			case 1:
				if i > 0 {
					b.WriteString("_")
				}
			case 2:
				if i > 0 {
					b.WriteString(seps[rng.IntN(len(seps))])
				}
			}
			b.WriteString(w)
			if rng.IntN(3) == 0 {
				fmt.Fprintf(&b, "%d", rng.IntN(100000))
			}
		}
		add(b.String())
	}

	uni := []rune("aé日本語中文한국어Ωπß\u212A\u0130İıſÅ🔐😀👍🏽\u200d\u0301\u00a0\u2028\u2029\u3000\u0085\u1680\u2000\u200b\ufeff\u00b2\u00bd٣१Ⅻ①\u0000\u007f !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~\r\n\t\v\f0123456789Zz")
	for range 500 {
		add(pick(uni, rng.IntN(60)))
	}
	ws := []rune(" \t\n\r\v\f\u00a0\u0085\u2028\u3000ab1.'")
	for range 400 {
		add(pick(ws, 1+rng.IntN(25)))
	}
	contr := []rune("'sStTrReEvVmMlLdDx 1")
	for range 200 {
		add(pick(contr, 1+rng.IntN(20)))
	}
	digits := []rune("0123456789 a.")
	for range 100 {
		add(pick(digits, 1+rng.IntN(30)))
	}
	short := []rune("abcXYZ019\r\n _-")
	for range 300 {
		add(pick(short, 1+rng.IntN(22)))
	}
	for range 150 {
		b := make([]byte, rng.IntN(40))
		for i := range b {
			b[i] = byte(rng.IntN(256))
		}
		add(string(b))
	}
	for range 20 {
		add(pick(alnum, 200+rng.IntN(600)))
	}
	for range 10 {
		add(strings.Repeat(word(), 5+rng.IntN(30)))
	}

	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	for _, s := range in {
		b2i := func(b bool) int {
			if b {
				return 1
			}
			return 0
		}
		fmt.Fprintf(w, "%s\t%d\t%x\t%d\t%d\t%d\n", hex.EncodeToString([]byte(s)), counter.Count(s),
			math.Float64bits(tokenRatio(counter, s)), b2i(failsTokenEfficiency(counter, s)),
			b2i(words.ContainsWord(s, 4)), b2i(words.ContainsWord(s, 5)))
	}
}
