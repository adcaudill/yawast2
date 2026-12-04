package finding_test

import (
	"encoding/json"
	"testing"

	"github.com/adcaudill/yawast2/pkg/finding"
)

func TestFingerprintStability(t *testing.T) {
	a := finding.Finding{RuleID: "inject.sqli.error-based", Location: finding.Location{URL: "HTTP://X.test/Item?id=1%27", Method: "get", Parameter: "id", ParameterIn: "query"}}
	b := finding.Finding{RuleID: "inject.sqli.error-based", Location: finding.Location{URL: "http://x.test/Item?id=2", Method: "GET", Parameter: "id", ParameterIn: "query"}}
	if a.ComputeFingerprint() != b.ComputeFingerprint() {
		t.Error("fingerprint should ignore query values and host/method case")
	}
	c := b
	c.Location.URL = "http://x.test/item"
	if c.ComputeFingerprint() == b.ComputeFingerprint() {
		t.Error("fingerprint should preserve path case")
	}
	d := b
	d.Key = "other"
	if d.ComputeFingerprint() == b.ComputeFingerprint() {
		t.Error("fingerprint should include key")
	}
}

func TestSeverityJSON(t *testing.T) {
	b, err := json.Marshal(finding.Finding{Severity: finding.SeverityHigh})
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	if out["severity"] != "high" || out["confidence"] != "tentative" {
		t.Errorf("got %v", out)
	}
	if _, err := finding.ParseSeverity("bogus"); err == nil {
		t.Error("expected error")
	}
}
