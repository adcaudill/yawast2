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

// The summary says how much of a scan went to waiting, when it's much.
func TestTextIdle(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		idle float64
		want string
	}{{40, "0 requests, 1m40s (40s of it waiting, the most for an email)\n"}, {6, "0 requests, 1m40s\n"}} {
		r := report()
		r.StartedAt = time.Unix(0, 0)
		r.FinishedAt = r.StartedAt.Add(100 * time.Second)
		r.Stats.Idle, r.Stats.IdleFor = tt.idle, map[string]float64{"a one-time code": 1, "an email": tt.idle - 1}
		var b bytes.Buffer
		if err := (&textWriter{w: &b}).Finish(r); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), tt.want) {
			t.Errorf("idle %v: lacks %q:\n%s", tt.idle, tt.want, b.String())
		}
	}
}
