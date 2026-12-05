package output

import (
	"bytes"
	"encoding/xml"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/pkg/finding"
)

func sampleReport() *finding.Report {
	start := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	return &finding.Report{
		Target: "https://staging.example.com/", StartedAt: start, FinishedAt: start.Add(90 * time.Second),
		Findings: []finding.Finding{
			{RuleID: "http.headers.csp.missing", Title: "CSP Missing", Severity: finding.SeverityLow, CheckID: "http.csp",
				Location: finding.Location{URL: "https://staging.example.com/"}},
			{RuleID: "inject.sqli", Title: "SQL Injection", Severity: finding.SeverityHigh, CheckID: "inject.sqli",
				Location: finding.Location{URL: "https://staging.example.com/p?id=1", Parameter: "id|x"}, Fingerprint: "f1"},
			{RuleID: "http.cookies.httponly.missing", Title: "No HttpOnly", Severity: finding.SeverityLow, CheckID: "http.cookies",
				Suppression: &finding.Suppression{Reason: "analytics cookie"}},
			{RuleID: "http.headers.hsts.missing", Title: "No HSTS", Severity: finding.SeverityLow, CheckID: "http.headers",
				BaselineState: finding.BaselineUnchanged},
		},
		Checks: []finding.CheckResult{
			{ID: "http.csp", Status: finding.CheckOK}, {ID: "inject.sqli", Status: finding.CheckOK},
			{ID: "http.cookies", Status: finding.CheckOK}, {ID: "http.headers", Status: finding.CheckOK},
			{ID: "http.cors", Status: finding.CheckOK},
			{ID: "inject.cmdi", Status: finding.CheckError, Reason: "boom\nstack"},
			{ID: "discovery.backups", Status: finding.CheckSkipped, Reason: "opt-in"},
		},
		Stats: finding.Stats{Requests: 1234, Suppressed: 1, Unchanged: 1},
	}
}

func render(t *testing.T, format string) string {
	t.Helper()
	var b bytes.Buffer
	w, err := New(format, &b)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Finish(sampleReport()); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestMarkdown(t *testing.T) {
	md := render(t, "markdown")
	for _, want := range []string{
		"## yawast: https://staging.example.com/",
		"**2 findings** (1 high, 1 low), 1 unchanged from the baseline, 1 suppressed · 1234 requests · 1m30s",
		"| HIGH | SQL Injection (`inject.sqli`) | https://staging.example.com/p?id=1 | id\\|x |",
		"Checks that failed: `inject.cmdi`",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in:\n%s", want, md)
		}
	}
	if strings.Index(md, "SQL Injection") > strings.Index(md, "CSP Missing") || strings.Contains(md, "No HSTS") || strings.Contains(md, "HttpOnly") {
		t.Errorf("order or filtering:\n%s", md)
	}
}

func TestJUnit(t *testing.T) {
	out := render(t, "junit")
	var doc struct {
		Suites []struct {
			Tests    int `xml:"tests,attr"`
			Failures int `xml:"failures,attr"`
			Errors   int `xml:"errors,attr"`
			Skipped  int `xml:"skipped,attr"`
		} `xml:"testsuite"`
	}
	if err := xml.Unmarshal([]byte(out), &doc); err != nil || len(doc.Suites) != 1 {
		t.Fatalf("%v\n%s", err, out)
	}
	// 4 findings (2 failed, 2 skipped) + http.cors passing + cmdi error + backups skipped.
	s := doc.Suites[0]
	if s.Tests != 7 || s.Failures != 2 || s.Errors != 1 || s.Skipped != 3 {
		t.Errorf("counts: %+v\n%s", s, out)
	}
	if !strings.Contains(out, `<failure message="SQL Injection" type="high">`) || !strings.Contains(out, "suppressed: analytics cookie") {
		t.Errorf("cases:\n%s", out)
	}
}
