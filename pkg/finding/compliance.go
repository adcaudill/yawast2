package finding

// ComplianceStatus is what a scan showed of one requirement.
type ComplianceStatus string

const (
	// CompliancePotentialViolation: findings the requirement covers.
	CompliancePotentialViolation ComplianceStatus = "potential-violation"
	// ComplianceNoFindings: checks that test the requirement ran, and
	// found nothing. Not proof of compliance: only what they test.
	ComplianceNoFindings ComplianceStatus = "no-findings"
	// ComplianceNotTested: none of the checks that test the requirement
	// ran (not selected, skipped, or above the scan's level).
	ComplianceNotTested ComplianceStatus = "not-tested"
	// ComplianceNotTestable: yawast doesn't test it: an external scan
	// can't observe it, or testing it costs too much (an idle wait).
	ComplianceNotTestable ComplianceStatus = "not-testable"
)

// ComplianceReport frames a report's findings by a compliance scheme's
// requirements. Added in schema 1.7.0.
type ComplianceReport struct {
	Scheme  string `json:"scheme"`  // "pci-dss"
	Name    string `json:"name"`    // "PCI DSS"
	Version string `json:"version"` // the scheme's version, "4.0.1"
	URL     string `json:"url,omitempty"`
	// Notice says what the framing is and isn't: findings are potential
	// violations, and a scan can't establish compliance.
	Notice       string                  `json:"notice"`
	Requirements []ComplianceRequirement `json:"requirements"`
}

// ComplianceRequirement is one requirement and what the scan showed of it.
type ComplianceRequirement struct {
	ID     string           `json:"id"`
	Title  string           `json:"title"`
	Status ComplianceStatus `json:"status"`
	// Note says how yawast tests the requirement, or why it can't.
	Note string `json:"note,omitempty"`
	// Findings are the fingerprints of the findings the requirement
	// covers, and Rules their rule IDs.
	Findings []string `json:"findings,omitempty"`
	Rules    []string `json:"rules,omitempty"`
	// Checks are the checks that test it and ran.
	Checks []string `json:"checks,omitempty"`
}
