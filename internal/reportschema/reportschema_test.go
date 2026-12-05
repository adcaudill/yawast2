package reportschema

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/pkg/finding"
)

// TestPublishedSchemaIsCurrent keeps docs/schema/report.json in step with
// the code (scripts/update-site-data.sh regenerates it).
func TestPublishedSchemaIsCurrent(t *testing.T) {
	want, err := JSON()
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile("../../docs/schema/report.json")
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("docs/schema/report.json is out of date: run scripts/update-site-data.sh (%v)", err)
	}
}

func TestReportValidates(t *testing.T) {
	s, err := Schema()
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := s.Resolve(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rep := finding.Report{
		SchemaVersion: finding.SchemaVersion, Tool: finding.Tool{Name: "yawast", Version: "test"}, Target: "https://x.test/",
		StartedAt: now, FinishedAt: now,
		Findings: []finding.Finding{{RuleID: "inject.sqli", Title: "SQL Injection", Severity: finding.SeverityHigh,
			Confidence: finding.ConfidenceCertain, CheckID: "inject.sqli", Location: finding.Location{URL: "https://x.test/?id=1", Parameter: "id"},
			Evidence: finding.Evidence{Payload: "'", Data: map[string]string{"technique": "error-based"}}, Fingerprint: "abc",
			Timestamp: now, BaselineState: finding.BaselineNew, Suppression: &finding.Suppression{Reason: "r", Match: "rule x"}}},
		Checks: []finding.CheckResult{{ID: "inject.sqli", Status: finding.CheckOK}},
		Stats:  finding.Stats{Requests: 10, BySev: map[string]int{"high": 1}},
		Rules:  []finding.Rule{},
	}
	b, _ := json.Marshal(rep)
	var doc map[string]any
	_ = json.Unmarshal(b, &doc)
	if err := resolved.Validate(doc); err != nil {
		t.Errorf("a report does not validate: %v", err)
	}
	// A newer report's added field is fine; a wrong severity is not.
	doc["added_in_a_later_version"] = true
	if err := resolved.Validate(doc); err != nil {
		t.Errorf("an added field: %v", err)
	}
	doc["findings"].([]any)[0].(map[string]any)["severity"] = "severe"
	if err := resolved.Validate(doc); err == nil {
		t.Error("a bad severity validated")
	}
}
