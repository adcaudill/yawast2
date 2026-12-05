package rules

import (
	"strings"
	"testing"
	"testing/fstest"
)

func TestDetails(t *testing.T) {
	c, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	r, _ := c.Get("inject.sqli")
	if r.Impact == "" || !strings.Contains(r.Details, "## How to fix it") || strings.Contains(r.Details, "impact:") {
		t.Errorf("inject.sqli: impact %q, details %q", r.Impact, r.Details)
	}

	rule := "rules:\n  - {id: a.b, name: A, severity: low, description: d}\n"
	for name, files := range map[string]fstest.MapFS{
		"unknown rule": {"catalog/x.yaml": {Data: []byte(rule)}, "catalog/details/c.d.md": {Data: []byte("text")}},
		"bad front":    {"catalog/x.yaml": {Data: []byte(rule)}, "catalog/details/a.b.md": {Data: []byte("---\nimpact: x\n")}},
		"unknown key":  {"catalog/x.yaml": {Data: []byte(rule)}, "catalog/details/a.b.md": {Data: []byte("---\nimpakt: x\n---\ntext")}},
	} {
		if _, err := Load(files); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	c, err = Load(fstest.MapFS{"catalog/x.yaml": {Data: []byte(rule)}, "catalog/details/a.b.md": {Data: []byte("---\nimpact: >-\n  It hurts.\n---\n\nHow it works.\n")}})
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := c.Get("a.b"); r.Impact != "It hurts." || r.Details != "How it works." {
		t.Errorf("a.b: %+v", r)
	}
}
