package main

import (
	"strings"
	"sync"
	"testing"
	"time"

	"tokdiff/tokenizer"
	"tokdiff/words"
)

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

var inputs = map[string]string{
	"github_token": "ghp_aB3dE5fG7hI9jK1mN3pQ5rS7tU9vW1xY3zA5",
	"base64":       "u3Jk9QxZ0bVt7LwRcY2mNa8PdE5sHfG1kT6vXq4WzBy0=",
	"hex":          "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
	"placeholder":  "this-is-a-long-readable-placeholder-value",
	"identifier":   "MIGRATE_HELM_2TO3",
}

var sink int

func BenchmarkCount(b *testing.B) {
	c, _ := tokenizer.New()
	for name, in := range inputs {
		b.Run(name, func(b *testing.B) {
			for range b.N {
				sink += c.Count(in)
			}
		})
	}
}

func BenchmarkFails(b *testing.B) {
	c, _ := tokenizer.New()
	words.ContainsWord("warm", 4)
	for name, in := range inputs {
		b.Run(name, func(b *testing.B) {
			for range b.N {
				if failsTokenEfficiency(c, in) {
					sink++
				}
			}
		})
	}
}

func TestStartup(t *testing.T) {
	t0 := time.Now()
	_, _ = tokenizer.New()
	t1 := time.Now()
	words.ContainsWord("warm", 4)
	t2 := time.Now()
	t.Logf("tokenizer.New %v, word list load %v", t1.Sub(t0), t2.Sub(t1))
}
