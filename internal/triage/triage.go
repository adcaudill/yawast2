// Package triage marks findings a team has already dealt with, so CI fails
// only on what is new: ignore rules (accepted or false-positive findings,
// each with a reason and an optional expiry) and a baseline (a previous
// report: findings in it are unchanged, others are new). Marked findings
// stay in the report; --fail-on counts only active, new ones.
package triage

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/adcaudill/yawast2/pkg/finding"
)

// Ignore is one ignore rule. A finding matches when every field given
// matches: its fingerprint; its rule ID (a glob such as http.headers.*);
// its URL (a path prefix such as /legacy/, or a re: regular expression
// matched against the whole URL). Reason is required. Expires (YYYY-MM-DD)
// ends the rule: after that day it no longer applies, so accepted risks
// are reviewed.
type Ignore struct {
	Fingerprint string `yaml:"fingerprint" json:"fingerprint,omitempty"`
	Rule        string `yaml:"rule" json:"rule,omitempty"`
	URL         string `yaml:"url" json:"url,omitempty"`
	Reason      string `yaml:"reason" json:"reason"`
	Expires     string `yaml:"expires" json:"expires,omitempty"`
}

func (ig Ignore) String() string {
	var parts []string
	for _, kv := range [][2]string{{"fingerprint", ig.Fingerprint}, {"rule", ig.Rule}, {"url", ig.URL}} {
		if kv[1] != "" {
			parts = append(parts, kv[0]+" "+kv[1])
		}
	}
	return strings.Join(parts, ", ")
}

type compiled struct {
	Ignore
	re      *regexp.Regexp
	expires time.Time
}

// Set applies ignore rules and a baseline to findings.
type Set struct {
	ignores  []compiled
	baseline map[string]bool // fingerprints; nil without a baseline
	// Expired lists ignore rules that no longer apply.
	Expired []Ignore
	// TicketKeys are the session ticket key names the baseline report
	// saw (its tls.ticket-key observations), by address, and BaselineAt
	// when it finished: tls.ticket-key compares them with this scan's.
	TicketKeys map[string]string
	BaselineAt time.Time
}

// New compiles ignore rules (dropping, and listing in Expired, those past
// their expiry at now) and reads the baseline report, if path is given.
func New(ignores []Ignore, baselinePath string, now time.Time) (*Set, error) {
	s := &Set{}
	for i, ig := range ignores {
		where := fmt.Sprintf("ignore rule %d (%s)", i+1, ig)
		if ig.Fingerprint == "" && ig.Rule == "" && ig.URL == "" {
			return nil, fmt.Errorf("ignore rule %d: give a fingerprint, rule, or url", i+1)
		}
		if strings.TrimSpace(ig.Reason) == "" {
			return nil, fmt.Errorf("%s: a reason is required", where)
		}
		c := compiled{Ignore: ig}
		if ig.Rule != "" {
			if _, err := path.Match(ig.Rule, ""); err != nil {
				return nil, fmt.Errorf("%s: rule pattern: %w", where, err)
			}
		}
		if strings.HasPrefix(ig.URL, "re:") {
			re, err := regexp.Compile(ig.URL[3:])
			if err != nil {
				return nil, fmt.Errorf("%s: %w", where, err)
			}
			c.re = re
		} else if ig.URL != "" && !strings.HasPrefix(ig.URL, "/") {
			return nil, fmt.Errorf("%s: url must be a path starting with / or a re: regular expression", where)
		}
		if ig.Expires != "" {
			t, err := time.Parse("2006-01-02", ig.Expires)
			if err != nil {
				return nil, fmt.Errorf("%s: expires must be a date (YYYY-MM-DD)", where)
			}
			c.expires = t.AddDate(0, 0, 1) // through the end of that day
			if !now.Before(c.expires) {
				s.Expired = append(s.Expired, ig)
				continue
			}
		}
		s.ignores = append(s.ignores, c)
	}
	if baselinePath != "" {
		b, err := readBaseline(baselinePath)
		if err != nil {
			return nil, err
		}
		s.baseline, s.TicketKeys, s.BaselineAt = b.fingerprints, b.ticketKeys, b.finishedAt
	}
	return s, nil
}

// baselineReport is what a baseline report gives: its findings'
// fingerprints, its session ticket key names, and when it finished.
type baselineReport struct {
	fingerprints map[string]bool
	ticketKeys   map[string]string
	finishedAt   time.Time
}

// readBaseline returns the fingerprints of a JSON report's findings.
func readBaseline(p string) (*baselineReport, error) {
	b, err := os.ReadFile(p) //nolint:gosec // a file the user names
	if err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	var rep struct {
		SchemaVersion string    `json:"schema_version"`
		FinishedAt    time.Time `json:"finished_at"`
		Findings      []struct {
			Fingerprint string `json:"fingerprint"`
		} `json:"findings"`
		Observations []struct {
			Kind    string `json:"kind"`
			Subject string `json:"subject"`
			Value   string `json:"value"`
		} `json:"observations"`
	}
	if err := json.Unmarshal(b, &rep); err != nil || rep.SchemaVersion == "" {
		return nil, fmt.Errorf("baseline %s: not a yawast JSON report (--format json)", p)
	}
	out := &baselineReport{fingerprints: map[string]bool{}, ticketKeys: map[string]string{}, finishedAt: rep.FinishedAt}
	for _, f := range rep.Findings {
		out.fingerprints[f.Fingerprint] = true
	}
	for _, o := range rep.Observations {
		if o.Kind == "tls.ticket-key" {
			out.ticketKeys[o.Subject] = o.Value
		}
	}
	return out, nil
}

// Empty reports whether the set does nothing.
func (s *Set) Empty() bool { return s == nil || (len(s.ignores) == 0 && s.baseline == nil) }

// Apply marks f: suppressed by the first matching ignore rule, and, with a
// baseline, new or unchanged.
func (s *Set) Apply(f *finding.Finding) {
	if s == nil {
		return
	}
	for _, ig := range s.ignores {
		if ig.matches(f) {
			f.Suppression = &finding.Suppression{Reason: ig.Reason, Match: ig.String(), Expires: ig.Expires}
			break
		}
	}
	if s.baseline != nil {
		f.BaselineState = finding.BaselineNew
		if s.baseline[f.Fingerprint] {
			f.BaselineState = finding.BaselineUnchanged
		}
	}
}

func (c compiled) matches(f *finding.Finding) bool {
	if c.Fingerprint != "" && !strings.EqualFold(c.Fingerprint, f.Fingerprint) {
		return false
	}
	if c.Rule != "" {
		if ok, _ := path.Match(c.Rule, f.RuleID); !ok {
			return false
		}
	}
	switch {
	case c.re != nil:
		return c.re.MatchString(f.Location.URL)
	case c.URL != "":
		p := f.Location.URL
		if i := strings.Index(p, "://"); i >= 0 {
			p = p[i+3:]
			if j := strings.IndexByte(p, '/'); j >= 0 {
				p = p[j:]
			} else {
				p = "/"
			}
		}
		return strings.HasPrefix(p, c.URL)
	}
	return true
}

// LoadIgnoreFile reads ignore rules from a YAML file: a list of rules, or
// a document with an "ignore" list.
func LoadIgnoreFile(p string) ([]Ignore, error) {
	b, err := os.ReadFile(p) //nolint:gosec // a file the user names
	if err != nil {
		return nil, err
	}
	var list []Ignore
	if err := yaml.Unmarshal(b, &list); err == nil {
		return list, nil
	}
	var doc struct {
		Ignore []Ignore `yaml:"ignore"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	if doc.Ignore == nil {
		return nil, errors.New(p + ": no ignore rules (a list, or an \"ignore\" list)")
	}
	return doc.Ignore, nil
}

// Active reports whether f counts toward --fail-on: not suppressed, and
// not unchanged from the baseline.
func Active(f finding.Finding) bool {
	return f.Suppression == nil && f.BaselineState != finding.BaselineUnchanged
}
