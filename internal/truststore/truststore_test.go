package truststore

import (
	"testing"
	"time"
)

func TestMozilla(t *testing.T) {
	s, err := Mozilla()
	if err != nil {
		t.Fatal(err)
	}
	if n := len(s.roots); n < 100 {
		t.Errorf("%d roots; the embedded store looks truncated", n)
	}
	distrusted := 0
	for _, r := range s.roots {
		if r.DistrustAfter == "" {
			continue
		}
		distrusted++
		if !r.DistrustedFor(r.distrust.Add(24*time.Hour)) || r.DistrustedFor(r.distrust.Add(-24*time.Hour)) {
			t.Errorf("%s: distrust date not applied", r.Name)
		}
		if got, ok := s.Lookup(r.Cert()); !ok || got != r {
			t.Errorf("%s: lookup", r.Name)
		}
	}
	if distrusted == 0 {
		t.Error("no roots with distrust dates; the report format may have changed")
	}
	if s.Source.Name != "mozilla-roots" || s.System {
		t.Errorf("source: %+v", s.Source)
	}
}

func TestParseRejectsBadData(t *testing.T) {
	for _, b := range []string{"", "[]", `[{"name":"x","pem":"nope"}]`} {
		if _, err := Parse([]byte(b), "x"); err == nil {
			t.Errorf("parsed %q", b)
		}
	}
}
