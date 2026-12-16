package triage

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/pkg/finding"
)

func TestApply(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	s, err := New([]Ignore{
		{Rule: "http.headers.*", URL: "/legacy/", Reason: "legacy app, being retired"},
		{Fingerprint: "ABC123", Reason: "false positive"},
		{URL: `re:\?debug=1$`, Reason: "debug page, internal only", Expires: "2026-12-05"},
		{Rule: "inject.*", Reason: "old", Expires: "2026-12-04"},
	}, "", now)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Expired) != 1 || s.Expired[0].Reason != "old" {
		t.Errorf("expired: %+v", s.Expired)
	}
	for _, tc := range []struct {
		f    finding.Finding
		want string
	}{
		{finding.Finding{RuleID: "http.headers.csp.missing", Location: finding.Location{URL: "https://x.test/legacy/a"}}, "legacy app, being retired"},
		{finding.Finding{RuleID: "http.headers.csp.missing", Location: finding.Location{URL: "https://x.test/new/"}}, ""},
		{finding.Finding{RuleID: "inject.sqli", Fingerprint: "abc123"}, "false positive"},
		{finding.Finding{RuleID: "inject.xss.reflected", Location: finding.Location{URL: "https://x.test/p?debug=1"}}, "debug page, internal only"},
		{finding.Finding{RuleID: "inject.xss.reflected", Location: finding.Location{URL: "https://x.test/p"}}, ""},
	} {
		f := tc.f
		s.Apply(&f)
		got := ""
		if f.Suppression != nil {
			got = f.Suppression.Reason
		}
		if got != tc.want || f.BaselineState != "" {
			t.Errorf("%s %s: %q (baseline %q), want %q", f.RuleID, f.Location.URL, got, f.BaselineState, tc.want)
		}
	}
	for _, bad := range []Ignore{{Rule: "x"}, {Reason: "r"}, {URL: "legacy", Reason: "r"}, {Rule: "[", Reason: "r"}, {Rule: "x", Reason: "r", Expires: "soon"}} {
		if _, err := New([]Ignore{bad}, "", now); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestBaselineTicketKeys(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "baseline.json")
	rep := `{"schema_version":"1.7.0","finished_at":"2026-12-01T10:00:00Z","findings":[{"fingerprint":"abc"}],
		"observations":[{"kind":"tls.ticket-key","subject":"example.com:443","value":"0011"},{"kind":"tls.grade","subject":"x","value":"A"}]}`
	if err := os.WriteFile(path, []byte(rep), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := New(nil, path, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(s.TicketKeys) != 1 || s.TicketKeys["example.com:443"] != "0011" || s.BaselineAt.Format(time.RFC3339) != "2026-12-01T10:00:00Z" {
		t.Errorf("%v %v", s.TicketKeys, s.BaselineAt)
	}
}
