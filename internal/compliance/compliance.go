// Package compliance frames a report's findings by a compliance scheme's
// requirements (see internal/rules' scheme files).
package compliance

import (
	"slices"
	"sort"

	"github.com/adcaudill/yawast2/internal/rules"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// Build frames rep by scheme: each requirement is a potential violation
// (findings under its rules, not suppressed), tested without findings (a
// check that can report one of its rules ran), not tested, or not testable
// from outside. checkRules gives the rules each check can report.
func Build(rep *finding.Report, s *rules.Scheme, checkRules map[string][]string) *finding.ComplianceReport {
	out := &finding.ComplianceReport{Scheme: s.ID, Name: s.Name, Version: s.Version, URL: s.URL, Notice: s.Notice}
	ran := map[string]bool{}
	for _, c := range rep.Checks {
		if c.Status == finding.CheckOK {
			ran[c.ID] = true
		}
	}
	for _, req := range s.Requirements {
		r := finding.ComplianceRequirement{ID: req.ID, Title: req.Title, Note: req.Note}
		if !req.Testable {
			r.Status = finding.ComplianceNotTestable
			out.Requirements = append(out.Requirements, r)
			continue
		}
		for _, f := range rep.Findings {
			if f.Suppression != nil || !slices.Contains(req.RuleIDs, f.RuleID) {
				continue
			}
			r.Findings = append(r.Findings, f.Fingerprint)
			if !slices.Contains(r.Rules, f.RuleID) {
				r.Rules = append(r.Rules, f.RuleID)
			}
		}
		for id, rs := range checkRules {
			if !ran[id] {
				continue
			}
			for _, rule := range rs {
				if slices.Contains(req.RuleIDs, rule) {
					r.Checks = append(r.Checks, id)
					break
				}
			}
		}
		sort.Strings(r.Rules)
		sort.Strings(r.Checks)
		switch {
		case len(r.Findings) > 0:
			r.Status = finding.CompliancePotentialViolation
		case len(r.Checks) > 0:
			r.Status = finding.ComplianceNoFindings
		default:
			r.Status = finding.ComplianceNotTested
		}
		out.Requirements = append(out.Requirements, r)
	}
	sort.SliceStable(out.Requirements, func(i, j int) bool {
		return requirementLess(out.Requirements[i].ID, out.Requirements[j].ID)
	})
	return out
}

// requirementLess orders requirement IDs by their numbers ("2.2.4" before
// "10.2.1").
func requirementLess(a, b string) bool {
	pa, pb := parts(a), parts(b)
	for i := 0; i < len(pa) && i < len(pb); i++ {
		if pa[i] != pb[i] {
			return pa[i] < pb[i]
		}
	}
	return len(pa) < len(pb)
}

func parts(id string) []int {
	var out []int
	n, any := 0, false
	for _, c := range id + "." {
		switch {
		case c >= '0' && c <= '9':
			n, any = n*10+int(c-'0'), true
		case c == '.' && any:
			out = append(out, n)
			n, any = 0, false
		}
	}
	return out
}
