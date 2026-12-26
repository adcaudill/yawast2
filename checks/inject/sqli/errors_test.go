package sqli

import (
	"math/rand/v2"
	"regexp/syntax"
	"strings"
	"testing"
	"unicode"

	"github.com/adcaudill/yawast2/internal/needle"
)

// sample writes a text re matches, its choices and its case at random.
//
//nolint:gosec // test data
func sample(re *syntax.Regexp, b *strings.Builder) {
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if re.Flags&syntax.FoldCase != 0 && rand.IntN(2) == 0 {
				r = unicode.SimpleFold(r)
			}
			b.WriteRune(r)
		}
	case syntax.OpCharClass:
		b.WriteRune(re.Rune[2*rand.IntN(len(re.Rune)/2)])
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		b.WriteByte('.')
	case syntax.OpAlternate:
		sample(re.Sub[rand.IntN(len(re.Sub))], b)
	case syntax.OpStar, syntax.OpPlus, syntax.OpQuest, syntax.OpRepeat:
		lo, hi := re.Min, re.Max
		switch re.Op {
		case syntax.OpStar:
			lo, hi = 0, 3
		case syntax.OpPlus:
			lo, hi = 1, 3
		case syntax.OpQuest:
			lo, hi = 0, 1
		}
		for range lo + rand.IntN(max(hi, lo)-lo+1) {
			sample(re.Sub[0], b)
		}
	default:
		for _, s := range re.Sub {
			sample(s, b)
		}
	}
}

// TestErrorsFound: no text a database's error matches is passed over for
// lack of its words.
func TestErrorsFound(t *testing.T) {
	t.Parallel()
	for _, e := range dbErrors {
		p, err := syntax.Parse(e.re.String(), syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		matched := 0
		for range 3000 {
			b := &strings.Builder{}
			b.WriteString("page ")
			sample(p, b)
			text := b.String() + " end"
			if !e.re.MatchString(text) {
				continue
			}
			matched++
			if !e.re.In(needle.NewText(text)) {
				t.Fatalf("%s: %q passed over", e.dbms, text)
			}
		}
		if matched < 1000 {
			t.Errorf("%s: only %d of 3000 samples match", e.dbms, matched)
		}
		if e.re.In(needle.NewText(ordinaryPage)) {
			t.Logf("%s: run on an ordinary page", e.dbms)
		}
	}
}

var ordinaryPage = "<!doctype html><html><body>" + strings.Repeat(`<div class="row"><a href="/projects/12/edit?tab=2" title="Edit &quot;Website&quot;">Website relaunch</a>
	<span data-id="4821">Updated 3 minutes ago by Alice, near the end of the list</span></div>`, 250) + "</body></html>"

func BenchmarkMatchAll(b *testing.B) {
	for b.Loop() {
		matchAll([]byte(ordinaryPage))
	}
}
