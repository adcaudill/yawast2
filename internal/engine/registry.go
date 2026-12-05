package engine

import (
	"fmt"
	"path"
	"slices"
	"sort"
	"sync"

	"github.com/adcaudill/yawast2/pkg/finding"
)

var (
	regMu    sync.RWMutex
	registry = map[string]Check{}
)

// Register adds a check to the global registry. It is intended to be called
// from init functions and panics on duplicate IDs.
func Register(c Check) {
	regMu.Lock()
	defer regMu.Unlock()
	id := c.Meta().ID
	if _, dup := registry[id]; dup {
		panic(fmt.Sprintf("engine: duplicate check id %q", id))
	}
	registry[id] = c
}

// Registered returns all registered checks sorted by phase, then ID.
func Registered() []Check {
	regMu.RLock()
	defer regMu.RUnlock()
	out := make([]Check, 0, len(registry))
	for _, c := range registry {
		out = append(out, c)
	}
	sortChecks(out)
	return out
}

func sortChecks(cs []Check) {
	sort.Slice(cs, func(i, j int) bool {
		mi, mj := cs[i].Meta(), cs[j].Meta()
		if mi.Phase != mj.Phase {
			return mi.Phase < mj.Phase
		}
		return mi.ID < mj.ID
	})
}

// Selection filters which checks run.
type Selection struct {
	// Include lists check ID patterns (path.Match syntax, e.g. "http.*").
	// Empty means all checks.
	Include []string
	// Tags restricts to checks carrying at least one of these tags.
	Tags []string
	// Exclude lists check ID patterns to skip.
	Exclude []string
	// MaxIntrusiveness caps how intrusive selected checks may be.
	MaxIntrusiveness Intrusiveness
	// Enable lists ID patterns of opt-in checks (Meta.OptIn) to run.
	Enable []string
}

// SkipOptIn is the Skip reason for opt-in checks that were not enabled.
const SkipOptIn = finding.ReasonOptIn

// Skip explains why a check was not selected.
type Skip struct {
	Meta   Meta
	Reason string
}

// Select applies s to checks, returning those to run and those skipped.
// Skips due to intrusiveness, and opt-in checks not enabled, are returned so
// users can see what they could add; checks filtered by explicit
// include/exclude are dropped.
func (s Selection) Select(checks []Check) (run []Check, skipped []Skip, err error) {
	for _, pats := range [][]string{s.Include, s.Exclude, s.Enable} {
		for _, p := range pats {
			if _, err := path.Match(p, ""); err != nil {
				return nil, nil, fmt.Errorf("invalid check pattern %q: %w", p, err)
			}
		}
	}
	for _, c := range checks {
		m := c.Meta()
		if len(s.Include) > 0 && !matchAny(s.Include, m.ID) {
			continue
		}
		if matchAny(s.Exclude, m.ID) {
			continue
		}
		if len(s.Tags) > 0 && !slices.ContainsFunc(m.Tags, func(t string) bool { return slices.Contains(s.Tags, t) }) {
			continue
		}
		if m.OptIn && !matchAny(s.Enable, m.ID) && !slices.Contains(s.Include, m.ID) {
			skipped = append(skipped, Skip{Meta: m, Reason: SkipOptIn})
			continue
		}
		if m.Intrusiveness > s.MaxIntrusiveness {
			skipped = append(skipped, Skip{Meta: m, Reason: fmt.Sprintf("requires intrusiveness %q", m.Intrusiveness)})
			continue
		}
		run = append(run, c)
	}
	return run, skipped, nil
}

func matchAny(patterns []string, id string) bool {
	for _, p := range patterns {
		if ok, _ := path.Match(p, id); ok {
			return true
		}
	}
	return false
}

// Explicit reports whether the check was named exactly (not by a pattern)
// in Include or Enable: such checks run even when the identified stack
// rules them out.
func (s Selection) Explicit(id string) bool {
	return slices.Contains(s.Include, id) || slices.Contains(s.Enable, id)
}
