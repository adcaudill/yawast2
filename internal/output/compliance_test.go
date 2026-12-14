package output

import (
	"bytes"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/pkg/finding"
)

func complianceReport() *finding.Report {
	r := sampleReport()
	r.Rules = []finding.Rule{{ID: "inject.sqli", Name: "SQL Injection", Compliance: map[string][]string{"pci-dss": {"6.2.4"}}}}
	r.Compliance = &finding.ComplianceReport{Scheme: "pci-dss", Name: "PCI DSS", Version: "4.0.1", Notice: "Potential violations only.",
		Requirements: []finding.ComplianceRequirement{
			{ID: "4.2.1", Title: "Strong cryptography", Status: finding.ComplianceNoFindings, Checks: []string{"tls.protocols"}},
			{ID: "6.2.4", Title: "Common attacks prevented", Status: finding.CompliancePotentialViolation,
				Findings: []string{"f1"}, Rules: []string{"inject.sqli"}},
			{ID: "10.2.1", Title: "Audit logs", Status: finding.ComplianceNotTestable, Note: "Not observable from outside."},
		}}
	return r
}

func renderReport(t *testing.T, format string, r *finding.Report) string {
	t.Helper()
	var b bytes.Buffer
	w, err := New(format, &b)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Finish(r); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestComplianceOutput(t *testing.T) {
	r := complianceReport()
	text := renderReport(t, "text", r)
	for _, want := range []string{"PCI DSS 4.0.1:", "1 potential violation, 1 no findings, 1 not testable by yawast",
		"6.2.4", "potential violation (1: inject.sqli)", "10.2.1  Audit logs: not testable by yawast"} {
		if !strings.Contains(text, want) {
			t.Errorf("text: no %q in\n%s", want, text)
		}
	}
	md := renderReport(t, "markdown", r)
	if !strings.Contains(md, "### PCI DSS 4.0.1") || !strings.Contains(md, "| 6.2.4 Common attacks prevented | potential violation | 1: `inject.sqli` |") {
		t.Errorf("markdown:\n%s", md)
	}
	html := renderReport(t, "html", r)
	if !strings.Contains(html, `<section id="compliance">`) || !strings.Contains(html, `<a href="#finding-1">SQL Injection</a>`) ||
		!strings.Contains(html, "req-potential-violation") {
		t.Errorf("html: compliance section missing or unlinked")
	}
	if sarif := renderReport(t, "sarif", r); !strings.Contains(sarif, `"pci-dss:6.2.4"`) {
		t.Errorf("sarif: no compliance tag")
	}
	// Without --compliance, no section.
	plain := sampleReport()
	if strings.Contains(renderReport(t, "text", plain), "PCI DSS") || strings.Contains(renderReport(t, "html", plain), `id="compliance"`) {
		t.Error("compliance section without a compliance report")
	}
}
