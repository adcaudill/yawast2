package web

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func ruleSet(t *testing.T, h http.Handler) string {
	t.Helper()
	rep := scan(t, h, false, CSP{})
	var ids []string
	for _, f := range rep.Findings {
		if f.RuleID != ruleCSPNoReporting { // TestCSPReporting's
			ids = append(ids, f.RuleID)
		}
	}
	sort.Strings(ids)
	return strings.Join(ids, " ")
}

// TestCSPReporting: an enforced policy with nowhere to report violations
// is reported once; report-uri or report-to (in the policy or a
// report-only one) is enough, and a meta policy's doesn't count.
func TestCSPReporting(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		h    http.Handler
		want int
	}{
		{"none", page("<p>hi</p>", "Content-Security-Policy", "default-src 'self'"), 1},
		{"report-uri", page("<p>hi</p>", "Content-Security-Policy", "default-src 'self'; report-uri /csp"), 0},
		{"report-to", page("<p>hi</p>", "Content-Security-Policy", "default-src 'self'; report-to csp"), 0},
		{"in the report-only policy", page("<p>hi</p>", "Content-Security-Policy", "default-src 'self'",
			"Content-Security-Policy-Report-Only", "script-src 'self'; report-uri /csp"), 0},
		{"meta only", page(`<html><head><meta http-equiv="Content-Security-Policy" content="default-src 'self'; report-uri /csp"></head><body>hi</body></html>`), 1},
		{"no policy", page("<p>hi</p>"), 0},
	} {
		if fs := rules(scan(t, c.h, false, CSP{}))[ruleCSPNoReporting]; len(fs) != c.want {
			t.Errorf("%s: %d findings", c.name, len(fs))
		}
	}
}

func TestCSPPolicies(t *testing.T) {
	t.Parallel()
	cases := []struct{ name, policy, want string }{
		{"strict", "script-src 'nonce-{n}' 'strict-dynamic' 'unsafe-inline' https:; object-src 'none'; base-uri 'none'", ""},
		{"self", "default-src 'self'; object-src 'none'", ""},
		{"unsafe-inline", "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; object-src 'none'",
			ruleCSPUnsafeEval + " " + ruleCSPUnsafeInline},
		{"frame-ancestors only", "frame-ancestors 'self'", ruleCSPNoScript},
		{"wildcards", "default-src 'self'; script-src 'self' https: data:; object-src 'none'", ruleCSPWildcard},
		{"allowlist bypass", "script-src 'self' https://ajax.googleapis.com https://www.google.com; object-src 'none'", ruleCSPBypass},
		{"nonce without base-uri", "script-src 'nonce-{n}'; object-src 'none'", ruleCSPBaseURI},
		{"plugins", "script-src 'self'", ruleCSPObjectSrc},
		{"syntax", "default-src 'self'; script-src self object-src 'none'", ruleCSPSyntax},
		{"deprecated", "default-src 'self'; block-all-mixed-content", ruleCSPDeprecated},
		// A fixed short nonce is both too short and reused.
		{"short nonce", "script-src 'nonce-abc12'; object-src 'none'; base-uri 'none'", ruleCSPNonce + " " + ruleCSPNonce},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var n atomic.Int64
			h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Security-Policy", strings.ReplaceAll(c.policy, "{n}", fmt.Sprintf("r4nd0mN0nce%010d", n.Add(1))))
				w.Header().Set("Content-Type", "text/html")
				fmt.Fprint(w, "<p>hi</p>")
			})
			if got := ruleSet(t, h); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// TestCSPMultiplePolicies: every policy applies, so a weakness one policy
// blocks is not reported.
func TestCSPMultiplePolicies(t *testing.T) {
	t.Parallel()
	h := page("<p>hi</p>", "Content-Security-Policy", "script-src 'self' 'unsafe-inline'; object-src 'none'",
		"Content-Security-Policy", "script-src 'self'")
	if got := ruleSet(t, h); got != "" {
		t.Errorf("got %q", got)
	}
}

func TestCSPMetaAndReportOnly(t *testing.T) {
	t.Parallel()
	meta := page(`<html><head><meta http-equiv="Content-Security-Policy" content="default-src 'self'; object-src 'none'"></head><body>hi</body></html>`)
	if got := ruleSet(t, meta); got != "" {
		t.Errorf("a meta policy counts: %q", got)
	}
	ro := page("<p>hi</p>", "Content-Security-Policy-Report-Only", "default-src 'self'")
	if got := ruleSet(t, ro); got != ruleCSPReportOnly {
		t.Errorf("report-only: %q", got)
	}
	if got := ruleSet(t, page("<p>hi</p>")); got != ruleCSPMissing {
		t.Errorf("missing: %q", got)
	}
}

// TestCSPNonceReuse: a nonce that stays the same across responses.
func TestCSPNonceReuse(t *testing.T) {
	t.Parallel()
	h := page("<p>hi</p>", "Content-Security-Policy", "script-src 'nonce-c2FtZW5vbmNlZXZlcnl0aW1l'; object-src 'none'; base-uri 'none'")
	rep := scan(t, h, false, CSP{})
	f := rules(rep)[ruleCSPNonce]
	if len(f) != 1 || !strings.Contains(f[0].Evidence.Data["problem"], "two responses") {
		t.Errorf("%+v", rep.Findings)
	}
}

// TestCSPGrouping: pages sharing a policy (with per-response nonces) are
// one group; a different policy is another.
func TestCSPGrouping(t *testing.T) {
	t.Parallel()
	var n atomic.Int64
	mux := http.NewServeMux()
	nonced := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Security-Policy", fmt.Sprintf("script-src 'nonce-perResponseNonce%06d' 'unsafe-inline'", n.Add(1)))
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, body)
	}
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		nonced(w, `<a href="/a">a</a><a href="/b">b</a><a href="/legacy">c</a>`)
	})
	mux.HandleFunc("/a", func(w http.ResponseWriter, _ *http.Request) { nonced(w, "a") })
	mux.HandleFunc("/b", func(w http.ResponseWriter, _ *http.Request) { nonced(w, "b") })
	mux.Handle("/legacy", page("old", "Content-Security-Policy", "script-src * 'unsafe-inline'"))
	rep := scan(t, mux, false, CSP{})
	obs := enginetest.Observations(rep, "http.csp")
	if len(obs) != 2 || obs[0].Data["pages"] != "3" || obs[0].Value != "strict" || obs[1].Value != "weak" {
		t.Errorf("observations: %+v", obs)
	}
	got := rules(rep)
	if len(got[ruleCSPUnsafeInline]) != 1 || len(got[ruleCSPWildcard]) != 1 || len(got[ruleCSPBaseURI]) != 1 {
		t.Errorf("findings: %v", enginetest.RuleIDs(rep))
	}
	// Both policies lack object-src: one finding, counting all four pages.
	if f := got[ruleCSPObjectSrc]; len(f) != 1 || f[0].Evidence.Data["pages"] != "4" {
		t.Errorf("object-src: %+v", f)
	}
}
