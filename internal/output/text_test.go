package output

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/pkg/finding"
)

func report() *finding.Report {
	now := time.Now()
	return &finding.Report{
		Tool: finding.Tool{Name: "yawast", Version: "test"}, Target: "https://example.com/", StartedAt: now, FinishedAt: now,
		Findings: []finding.Finding{{RuleID: "inject.sqli", Title: "SQL Injection", Severity: finding.SeverityHigh,
			Location: finding.Location{URL: "https://example.com/?id=1", Method: "GET", Parameter: "id", ParameterIn: "query"}}},
	}
}

func TestTextColor(t *testing.T) {
	var plain, color bytes.Buffer
	if err := (&textWriter{w: &plain}).Finish(report()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain.String(), "\x1b[") {
		t.Errorf("plain output has escapes:\n%s", plain.String())
	}
	for _, want := range []string{"[HIGH] SQL Injection (inject.sqli)", "    at:        GET https://example.com/?id=1", "\n1 finding, 0 requests"} {
		if !strings.Contains(plain.String(), want) {
			t.Errorf("plain output lacks %q:\n%s", want, plain.String())
		}
	}
	if err := (&textWriter{w: &color, color: true}).Finish(report()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(color.String(), "\x1b[1;38;5;208m[HIGH]\x1b[0m") {
		t.Errorf("color output:\n%q", color.String())
	}
	if useColor(&plain) {
		t.Error("a buffer is not a terminal")
	}
}
