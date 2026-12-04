package output

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/adcaudill/yawast2/pkg/finding"
)

// SARIF 2.1.0, the subset needed for GitHub code scanning and similar tools.
type sarifWriter struct{ w io.Writer }

func (*sarifWriter) OnEvent(finding.Event) {}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	ShortDescription sarifText      `json:"shortDescription"`
	FullDescription  sarifText      `json:"fullDescription"`
	Help             sarifText      `json:"help"`
	HelpURI          string         `json:"helpUri,omitempty"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
}

type sarifLocation struct {
	PhysicalLocation struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
	} `json:"physicalLocation"`
}

// securitySeverity maps to GitHub's numeric security-severity scale.
var securitySeverity = map[finding.Severity]string{
	finding.SeverityInfo:     "0.0",
	finding.SeverityLow:      "3.0",
	finding.SeverityMedium:   "5.5",
	finding.SeverityHigh:     "8.0",
	finding.SeverityCritical: "9.5",
}

func sarifLevel(s finding.Severity) string {
	switch {
	case s >= finding.SeverityHigh:
		return "error"
	case s >= finding.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

func (s *sarifWriter) Finish(r *finding.Report) error {
	driver := sarifDriver{
		Name:           r.Tool.Name,
		Version:        r.Tool.Version,
		InformationURI: "https://github.com/adcaudill/yawast2",
		Rules:          []sarifRule{},
	}
	for _, rule := range r.Rules {
		sr := sarifRule{
			ID:               rule.ID,
			Name:             rule.Name,
			ShortDescription: sarifText{rule.Name},
			FullDescription:  sarifText{rule.Description},
			Help:             sarifText{rule.Remediation},
			Properties: map[string]any{
				"tags":              append([]string{"security"}, rule.Tags...),
				"security-severity": securitySeverity[rule.Severity],
			},
		}
		if len(rule.References) > 0 {
			sr.HelpURI = rule.References[0].URL
		}
		driver.Rules = append(driver.Rules, sr)
	}

	results := []sarifResult{}
	for _, f := range r.Findings {
		msg := f.Title
		if f.Location.Parameter != "" {
			msg = fmt.Sprintf("%s (parameter %q in %s)", msg, f.Location.Parameter, f.Location.ParameterIn)
		} else if f.Key != "" {
			msg = fmt.Sprintf("%s (%s)", msg, f.Key)
		}
		var loc sarifLocation
		loc.PhysicalLocation.ArtifactLocation.URI = f.Location.URL
		results = append(results, sarifResult{
			RuleID:              f.RuleID,
			Level:               sarifLevel(f.Severity),
			Message:             sarifText{msg},
			Locations:           []sarifLocation{loc},
			PartialFingerprints: map[string]string{"yawast/v1": f.Fingerprint},
		})
	}

	enc := json.NewEncoder(s.w)
	enc.SetIndent("", "  ")
	return enc.Encode(sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{{Tool: sarifTool{Driver: driver}, Results: results}},
	})
}
