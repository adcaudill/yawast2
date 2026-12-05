package csp

import (
	"strings"
	"testing"
)

func TestSyntax(t *testing.T) {
	cases := []struct{ policy, want string }{
		{"default-src 'self'; script-src 'self' https://cdn.example.com", ""},
		{"script-src self", "must be quoted"},
		{"script-src 'self' object-src 'none'", "semicolon is probably missing"},
		{"scirpt-src 'self'", "unknown directive scirpt-src"}, //nolint:misspell // the typo is the test
		{"script-src 'none' https://a.example", "'none' is ignored"},
		{"script-src 'self'; script-src *", "duplicate script-src"},
		{"script-src 'nonce-'", "malformed nonce"},
		{"script-src 'sha256-abc'", "malformed hash"},
		{"script-src 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='", ""},
		{"script-src 'unsafe-everything'", "unknown keyword"},
		{"upgrade-insecure-requests; report-to csp", ""},
		{"script-src-attr 'none' 'report-sample'", ""},
	}
	for _, c := range cases {
		p := Parse(c.policy)
		got := strings.Join(p.Problems, "; ")
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%q: problems %q, want %q", c.policy, got, c.want)
		}
	}
	if p := Parse("default-src 'self'; block-all-mixed-content"); len(p.Deprecated) != 1 {
		t.Errorf("deprecated: %v", p.Deprecated)
	}
	if p := ParseMeta("default-src 'self'; frame-ancestors 'none'"); !strings.Contains(strings.Join(p.Problems, ""), "ignored in a <meta>") {
		t.Errorf("meta: %v", p.Problems)
	}
	if ps := ParseHeader("default-src 'self', script-src 'nonce-abcdefghijklmnop'", false); len(ps) != 2 {
		t.Errorf("comma-separated policies: %d", len(ps))
	}
}

func TestEvaluate(t *testing.T) {
	cases := []struct {
		policy                 string
		class                  Class
		inline, eval, object   bool
		wildcards, bypassHosts string
	}{
		{"frame-ancestors 'self'", ClassNone, true, true, true, "", ""},
		{"default-src 'self'", ClassAllowlist, false, false, false, "", ""},
		{"script-src 'self' 'unsafe-inline'", ClassWeak, true, false, true, "", ""},
		// A nonce makes browsers ignore 'unsafe-inline' (kept for old browsers).
		{"script-src 'nonce-r4nd0mR4nd0mR4nd0m' 'unsafe-inline' 'strict-dynamic' https:; object-src 'none'; base-uri 'none'", ClassStrict, false, false, false, "", ""},
		{"script-src 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='; object-src 'none'", ClassStrict, false, false, false, "", ""},
		{"default-src *; object-src 'none'", ClassWeak, false, false, false, "*", ""},
		{"script-src 'self' https: data:", ClassWeak, false, false, true, "https: data:", ""},
		{"script-src 'self' 'unsafe-eval'", ClassAllowlist, false, true, true, "", ""},
		{"script-src 'self' https://ajax.googleapis.com *.google.com https://mybucket.s3.amazonaws.com https://cdn.example.com", ClassAllowlist,
			false, false, true, "", "ajax.googleapis.com accounts.google.com mybucket.s3.amazonaws.com"},
		{"script-src 'self' https://accounts.google.com/gsi/client https://www.gstatic.com/recaptcha/ https://maps.googleapis.com/", ClassAllowlist,
			false, false, true, "", "maps.googleapis.com"},
		{"script-src 'self'; script-src-attr 'unsafe-inline'", ClassWeak, true, false, true, "", ""},
		{"default-src 'self'; script-src-elem 'self'", ClassAllowlist, false, false, false, "", ""},
	}
	for _, c := range cases {
		p := Parse(c.policy)
		var hosts []string
		for _, b := range p.Bypasses() {
			hosts = append(hosts, b.Host)
		}
		got := []any{p.Classify(), p.AllowsInline(), p.AllowsEval(), p.ObjectUnrestricted(), strings.Join(p.WildcardSources(), " "), strings.Join(hosts, " ")}
		want := []any{c.class, c.inline, c.eval, c.object, c.wildcards, c.bypassHosts}
		for i := range got {
			if got[i] != want[i] {
				t.Errorf("%q: got %v, want %v", c.policy, got, want)
				break
			}
		}
	}
}
