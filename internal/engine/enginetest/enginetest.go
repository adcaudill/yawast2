// Package enginetest runs checks through the real engine for unit tests.
package enginetest

import (
	"context"
	"net/url"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/rules"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// Run scans target with the given checks at the given level and returns the
// report. It fails the test if the scan itself errors.
func Run(t testing.TB, target string, level engine.Intrusiveness, checks ...engine.Check) *finding.Report {
	t.Helper()
	return RunWith(t, target, level, engine.Settings{}, checks...)
}

// RunWith is Run with scan settings.
func RunWith(t testing.TB, target string, level engine.Intrusiveness, settings engine.Settings, checks ...engine.Check) *finding.Report {
	t.Helper()
	return RunWithOptions(t, target, level, settings, httpx.DefaultOptions(), checks...)
}

// RunWithOptions is RunWith with HTTP client options (such as the headers
// --header gives).
func RunWithOptions(t testing.TB, target string, level engine.Intrusiveness, settings engine.Settings, opts httpx.Options,
	checks ...engine.Check) *finding.Report {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatalf("parse target: %v", err)
	}
	cat, err := rules.Default()
	if err != nil {
		t.Fatalf("load catalog: %v", err)
	}
	client, err := httpx.New(opts)
	if err != nil {
		t.Fatalf("http client: %v", err)
	}
	rep, err := engine.Run(context.Background(), engine.Config{
		Target:   u,
		Checks:   checks,
		Level:    level,
		Settings: settings,
		HTTP:     client,
		Catalog:  cat,
		Tool:     finding.Tool{Name: "yawast", Version: "test"},
	})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	for _, c := range rep.Checks {
		if c.Status == finding.CheckError {
			t.Errorf("check %s failed: %s", c.ID, c.Reason)
		}
	}
	return rep
}

// RuleIDs returns the rule ID of each finding, in report order.
func RuleIDs(rep *finding.Report) []string {
	out := make([]string, len(rep.Findings))
	for i, f := range rep.Findings {
		out[i] = f.RuleID
	}
	return out
}

// Find returns findings for the given rule.
func Find(rep *finding.Report, ruleID string) []finding.Finding {
	var out []finding.Finding
	for _, f := range rep.Findings {
		if f.RuleID == ruleID {
			out = append(out, f)
		}
	}
	return out
}

// Observations returns the report's observations of the given kind.
func Observations(rep *finding.Report, kind string) []finding.Observation {
	var out []finding.Observation
	for _, o := range rep.Observations {
		if o.Kind == kind {
			out = append(out, o)
		}
	}
	return out
}
