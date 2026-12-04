package retire

import (
	"strings"
	"testing"
)

func TestIsAtOrAbove(t *testing.T) {
	for _, tt := range []struct {
		a, b string
		want bool
	}{
		{"1.12.4", "1.9.0", true},
		{"1.9.0", "1.12.4", false},
		{"3.5.0", "3.5.0", true},
		{"3.5", "3.5.0", true}, // missing parts are 0
		{"1.0.0", "1.0.0-rc1", true},
		{"1.0.0-rc1", "1.0.0", false},
		{"1.0.0-beta", "1.0.0-alpha", true},
		// As in Retire.js: a trailing non-numeric part ranks below the
		// implied 0 of the shorter version.
		{"2.0.0+build", "2.0.0", false},
	} {
		if got := IsAtOrAbove(tt.a, tt.b); got != tt.want {
			t.Errorf("IsAtOrAbove(%q, %q) = %v", tt.a, tt.b, got)
		}
	}
}

func TestEmbedded(t *testing.T) {
	r, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	if len(r.components) < 50 {
		t.Errorf("only %d components", len(r.components))
	}
	// A few patterns use regex features Go lacks (lookbehind); keep it small.
	if len(r.Skipped) > 5 {
		t.Errorf("%d skipped patterns: %v", len(r.Skipped), r.Skipped)
	}
}

func findJQuery(ds []Detection) *Detection {
	for i := range ds {
		if ds[i].Component == "jquery" {
			return &ds[i]
		}
	}
	return nil
}

func TestScan(t *testing.T) {
	r, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}

	d := findJQuery(r.ScanURL("https://cdn.example.com/libs/jquery/1.12.4/jquery.min.js"))
	if d == nil || d.Version != "1.12.4" || d.Method != "uri" || len(d.Vulns) == 0 {
		t.Fatalf("jquery uri: %+v", d)
	}
	if d.MaxSeverity() == "" || len(d.Vulns[0].IDs()) == 0 {
		t.Errorf("vulnerability details missing: %+v", d.Vulns[0])
	}

	d = findJQuery(r.ScanURL("https://example.com/js/jquery-1.8.3.min.js?v=2"))
	if d == nil || d.Version != "1.8.3" || d.Method != "filename" {
		t.Errorf("jquery filename: %+v", d)
	}

	// Bundler content hashes are not versions.
	if ds := r.ScanURL("https://example.com/assets/jquery-3a7f9c2e1b.js"); findJQuery(ds) != nil {
		t.Errorf("hash taken as version: %+v", ds)
	}

	d = findJQuery(r.ScanContent([]byte("/*! jQuery v1.8.3 jquery.com | jquery.org/license */\n(function(){})();")))
	if d == nil || d.Version != "1.8.3" || d.Method != "filecontent" || len(d.Vulns) == 0 {
		t.Errorf("jquery content: %+v", d)
	}

	// A current jQuery has no listed vulnerabilities.
	d = findJQuery(r.ScanContent([]byte("/*! jQuery v3.7.1 | (c) OpenJS Foundation */")))
	if d == nil || len(d.Vulns) != 0 {
		t.Errorf("jquery 3.7.1: %+v", d)
	}

	if ds := r.ScanContent([]byte(strings.Repeat("var x = 1;\n", 100))); len(ds) != 0 {
		t.Errorf("plain script matched: %+v", ds)
	}
}
