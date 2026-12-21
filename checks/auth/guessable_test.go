package auth

import (
	"testing"

	"github.com/adcaudill/yawast2/internal/tokens"
)

// TestGuessable: random tokens under 128 bits and short random codes of 32
// bits or more aren't guessable; a pattern, or a code of fewer, is.
func TestGuessable(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		p    tokens.Pattern
		want bool
	}{
		{tokens.Pattern{}, false},
		{tokens.Pattern{Kind: "under-128", Bits: 126}, false},
		{tokens.Pattern{Kind: "short", Bits: 59}, false},
		{tokens.Pattern{Kind: "short", Bits: 20}, true},
		{tokens.Pattern{Kind: "counter"}, true},
		{tokens.Pattern{Kind: "timestamp"}, true},
	} {
		if got := guessable(tt.p); got != tt.want {
			t.Errorf("%+v: %v, want %v", tt.p, got, tt.want)
		}
	}
}
