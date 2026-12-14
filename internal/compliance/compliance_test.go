package compliance

import (
	"testing"

	"github.com/adcaudill/yawast2/internal/rules"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func TestBuild(t *testing.T) {
	s := &rules.Scheme{ID: "x", Name: "X", Version: "1", Requirements: []rules.Requirement{
		{ID: "10.1", Title: "ten", Testable: true, RuleIDs: []string{"a.found"}},
		{ID: "2.1", Title: "two", Testable: true, RuleIDs: []string{"a.clean"}},
		{ID: "3.1", Title: "three", Testable: true, RuleIDs: []string{"a.unrun"}},
		{ID: "4.1", Title: "four", Testable: false},
		{ID: "5.1", Title: "five", Testable: true, RuleIDs: []string{"a.suppressed"}},
	}}
	rep := &finding.Report{
		Findings: []finding.Finding{
			{RuleID: "a.found", Fingerprint: "f1"},
			{RuleID: "a.suppressed", Fingerprint: "f2", Suppression: &finding.Suppression{}},
		},
		Checks: []finding.CheckResult{{ID: "c.found", Status: finding.CheckOK}, {ID: "c.clean", Status: finding.CheckOK},
			{ID: "c.unrun", Status: finding.CheckSkipped}, {ID: "c.supp", Status: finding.CheckOK}},
	}
	got := Build(rep, s, map[string][]string{"c.found": {"a.found"}, "c.clean": {"a.clean"}, "c.unrun": {"a.unrun"},
		"c.supp": {"a.suppressed"}})
	want := map[string]finding.ComplianceStatus{"2.1": finding.ComplianceNoFindings, "3.1": finding.ComplianceNotTested,
		"4.1": finding.ComplianceNotTestable, "5.1": finding.ComplianceNoFindings, "10.1": finding.CompliancePotentialViolation}
	var order []string
	for _, r := range got.Requirements {
		order = append(order, r.ID)
		if r.Status != want[r.ID] {
			t.Errorf("%s: %s, want %s", r.ID, r.Status, want[r.ID])
		}
		if r.ID == "10.1" && (len(r.Findings) != 1 || r.Findings[0] != "f1" || r.Rules[0] != "a.found") {
			t.Errorf("10.1: %+v", r)
		}
	}
	if order[0] != "2.1" || order[len(order)-1] != "10.1" {
		t.Errorf("order %v", order)
	}
}
