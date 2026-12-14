package output

import (
	"fmt"
	"strings"

	"github.com/adcaudill/yawast2/pkg/finding"
)

// complianceLabel is a requirement status in words.
func complianceLabel(s finding.ComplianceStatus) string {
	switch s {
	case finding.CompliancePotentialViolation:
		return "potential violation"
	case finding.ComplianceNoFindings:
		return "no findings"
	case finding.ComplianceNotTested:
		return "not tested"
	case finding.ComplianceNotTestable:
		return "not testable by yawast"
	}
	return string(s)
}

// complianceTitle is the compliance section's heading: "PCI DSS 4.0.1".
func complianceTitle(c *finding.ComplianceReport) string {
	return strings.TrimSpace(c.Name + " " + c.Version)
}

// complianceCounts summarizes the requirements by status.
func complianceCounts(c *finding.ComplianceReport) string {
	n := map[finding.ComplianceStatus]int{}
	for _, r := range c.Requirements {
		n[r.Status]++
	}
	var parts []string
	for _, s := range []finding.ComplianceStatus{finding.CompliancePotentialViolation, finding.ComplianceNoFindings,
		finding.ComplianceNotTested, finding.ComplianceNotTestable} {
		if n[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n[s], complianceLabel(s)))
		}
	}
	return strings.Join(parts, ", ")
}
