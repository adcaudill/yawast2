package rules

import (
	"bytes"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"sort"

	"go.yaml.in/yaml/v3"
)

// Scheme is a compliance scheme: its requirements, each with the rules
// whose findings show a potential violation of it.
type Scheme struct {
	ID           string        `yaml:"scheme"`
	Name         string        `yaml:"name"`
	Version      string        `yaml:"version"`
	URL          string        `yaml:"url"`
	Notice       string        `yaml:"notice"`
	Requirements []Requirement `yaml:"requirements"`
}

// Requirement is one of a scheme's requirements.
type Requirement struct {
	ID    string `yaml:"id"`
	Title string `yaml:"title"`
	// Testable is false for what an external scan can't observe.
	Testable bool   `yaml:"testable"`
	Note     string `yaml:"note"`
	// Patterns are rule IDs, or path.Match patterns of them ("tls.cert.*").
	Patterns []string `yaml:"rules"`
	// CWEs match every rule with one of these weaknesses (a scheme
	// defined by CWE, such as the OWASP Top 10): rules added later are
	// mapped without editing the scheme.
	CWEs []int `yaml:"cwes"`
	// RuleIDs are the catalog's rules the patterns match.
	RuleIDs []string `yaml:"-"`
}

// loadSchemes reads catalog/compliance/*.yaml, matches each requirement's
// patterns to the catalog's rules (every pattern must match one), and
// records the requirements on the rules.
func loadSchemes(fsys fs.FS, c *Catalog) error {
	paths, err := fs.Glob(fsys, "catalog/compliance/*.yaml")
	if err != nil {
		return err
	}
	ids := make([]string, 0, len(c.byID))
	for id := range c.byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	c.schemes = map[string]*Scheme{}
	for _, p := range paths {
		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		s := &Scheme{}
		if err := dec.Decode(s); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		if s.ID == "" || s.Name == "" || len(s.Requirements) == 0 {
			return fmt.Errorf("%s: a scheme needs an id, a name, and requirements", p)
		}
		if _, dup := c.schemes[s.ID]; dup {
			return fmt.Errorf("%s: duplicate scheme %q", p, s.ID)
		}
		seenReq := map[string]bool{}
		for i := range s.Requirements {
			r := &s.Requirements[i]
			if r.ID == "" || r.Title == "" || seenReq[r.ID] {
				return fmt.Errorf("%s: requirement %q: an id (unique) and a title are needed", p, r.ID)
			}
			seenReq[r.ID] = true
			if !r.Testable && (len(r.Patterns) > 0 || len(r.CWEs) > 0) {
				return fmt.Errorf("%s: requirement %s: not testable, but has rules", p, r.ID)
			}
			if len(r.CWEs) > 0 {
				for _, id := range ids {
					if slices.ContainsFunc(c.byID[id].CWE, func(w int) bool { return slices.Contains(r.CWEs, w) }) {
						r.RuleIDs = append(r.RuleIDs, id)
					}
				}
			}
			for _, pat := range r.Patterns {
				matched := false
				for _, id := range ids {
					if ok, err := path.Match(pat, id); err != nil {
						return fmt.Errorf("%s: requirement %s: pattern %q: %w", p, r.ID, pat, err)
					} else if ok {
						matched = true
						if !slices.Contains(r.RuleIDs, id) {
							r.RuleIDs = append(r.RuleIDs, id)
						}
					}
				}
				if !matched {
					return fmt.Errorf("%s: requirement %s: pattern %q matches no rule", p, r.ID, pat)
				}
			}
			sort.Strings(r.RuleIDs)
			if r.Testable && len(r.RuleIDs) == 0 {
				return fmt.Errorf("%s: requirement %s: testable, but no rules", p, r.ID)
			}
			for _, id := range r.RuleIDs {
				rule := c.byID[id]
				if rule.Compliance == nil {
					rule.Compliance = map[string][]string{}
				}
				rule.Compliance[s.ID] = append(rule.Compliance[s.ID], r.ID)
				c.byID[id] = rule
			}
		}
		c.schemes[s.ID] = s
	}
	return nil
}

// Scheme returns the compliance scheme with the given ID.
func (c *Catalog) Scheme(id string) (*Scheme, bool) {
	s, ok := c.schemes[id]
	return s, ok
}

// Schemes returns the IDs of the catalog's compliance schemes, sorted.
func (c *Catalog) Schemes() []string {
	out := make([]string, 0, len(c.schemes))
	for id := range c.schemes {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}
