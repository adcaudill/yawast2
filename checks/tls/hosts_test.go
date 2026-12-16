package tlscheck

import (
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
)

func TestTLSDiff(t *testing.T) {
	t.Parallel()
	base := engine.HostTLS{Versions: []string{"TLS 1.2", "TLS 1.3"},
		Suites: map[string][]string{"TLS 1.2": {"A", "B"}, "TLS 1.3": {"X"}},
		Groups: map[string][]string{"TLS 1.3": {"x25519"}}}
	if d := tlsDiff(base, base); len(d) != 0 {
		t.Errorf("same: %v", d)
	}
	weaker := engine.HostTLS{Versions: []string{"TLS 1.0", "TLS 1.2"},
		Suites: map[string][]string{"TLS 1.0": {"C"}, "TLS 1.2": {"A", "C"}},
		Groups: map[string][]string{}}
	got := strings.Join(tlsDiff(base, weaker), "; ")
	want := "also offers TLS 1.0; doesn't offer TLS 1.3; TLS 1.2 suites also: C; TLS 1.2 suites without: B"
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}
