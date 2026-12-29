// rxgo: Go reference for the Blood regex differential test and benchmark.
//
//	rxgo dump  patterns.hex inputs.list            -> "p i lo hi g1lo g1hi ..." per match (stdlib regexp)
//	rxgo dumpre2 patterns.hex inputs.list          -> same with go-re2 (betterleaks' engine)
//	rxgo bench patterns.hex inputs.list reps idx,idx,... -> "p i bytes matches stdlib_ns re2_ns"
package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	gore2 "github.com/betterleaks/go-re2"
)

func lines(path string) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

type finder interface {
	FindAllSubmatchIndex(b []byte, n int) [][]int
	FindAllIndex(b []byte, n int) [][]int
}

func main() {
	mode := os.Args[1]
	pats := lines(os.Args[2])
	var inputs [][]byte
	for _, p := range lines(os.Args[3]) {
		b, err := os.ReadFile(p)
		if err != nil {
			panic(err)
		}
		inputs = append(inputs, b)
	}
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	switch mode {
	case "dump", "dumpre2":
		for pi, h := range pats {
			pb, _ := hex.DecodeString(h)
			var re finder
			var err error
			if mode == "dump" {
				re, err = regexp.Compile(string(pb))
			} else {
				re, err = gore2.Compile(string(pb))
			}
			if err != nil {
				fmt.Fprintf(w, "%d ERR\n", pi)
				continue
			}
			for ii, d := range inputs {
				for _, m := range re.FindAllSubmatchIndex(d, -1) {
					fmt.Fprintf(w, "%d %d", pi, ii)
					for _, v := range m {
						fmt.Fprintf(w, " %d", v)
					}
					fmt.Fprintln(w)
				}
			}
		}
	case "bench":
		reps, _ := strconv.Atoi(os.Args[4])
		for _, s := range strings.Split(os.Args[5], ",") {
			pi, _ := strconv.Atoi(s)
			pb, _ := hex.DecodeString(pats[pi])
			std, err1 := regexp.Compile(string(pb))
			r2, err2 := gore2.Compile(string(pb))
			if err1 != nil || err2 != nil {
				fmt.Fprintf(w, "%d ERR\n", pi)
				continue
			}
			for ii, d := range inputs {
				nm := len(std.FindAllIndex(d, -1))
				r2.FindAllIndex(d, -1)
				bs, br := int64(1<<62), int64(1<<62)
				for r := 0; r < reps; r++ {
					t0 := time.Now()
					std.FindAllIndex(d, -1)
					t1 := time.Now()
					r2.FindAllIndex(d, -1)
					t2 := time.Now()
					if v := t1.Sub(t0).Nanoseconds(); v < bs {
						bs = v
					}
					if v := t2.Sub(t1).Nanoseconds(); v < br {
						br = v
					}
				}
				fmt.Fprintf(w, "%d %d %d %d %d %d\n", pi, ii, len(d), nm, bs, br)
			}
			w.Flush()
		}
	}
}
