package all_test

import (
	"regexp"
	"testing"

	_ "github.com/adcaudill/yawast2/checks/all"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/rules"
	"github.com/adcaudill/yawast2/pkg/finding"
)

var checkID = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*(\.[a-z0-9]+(-[a-z0-9]+)*)+$`)

// TestRegistryConsistency guards the contract between checks and the rule
// catalog: every declared rule exists, and every rule is reachable.
func TestRegistryConsistency(t *testing.T) {
	cat, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	used := map[string]bool{}
	for _, c := range engine.Registered() {
		m := c.Meta()
		if !checkID.MatchString(m.ID) {
			t.Errorf("check id %q is not a lowercase dotted id", m.ID)
		}
		if m.Name == "" || m.Description == "" {
			t.Errorf("check %s: name and description are required", m.ID)
		}
		for _, r := range m.Rules {
			if _, ok := cat.Get(r); !ok {
				t.Errorf("check %s declares unknown rule %q", m.ID, r)
			}
			used[r] = true
		}
	}
	for _, r := range cat.All() {
		if !used[r.ID] {
			t.Errorf("rule %s is not emitted by any check", r.ID)
		}
	}
}

// TestObservationKinds guards the same contract for observations: every
// declared kind exists, and every kind is recorded by some check (or by the
// engine itself).
func TestObservationKinds(t *testing.T) {
	used := map[string]bool{"target.redirect": true} // recorded by the engine (Config.TargetRedirect)
	for _, c := range engine.Registered() {
		m := c.Meta()
		for _, k := range m.Observes {
			if _, ok := finding.ObservationKinds[k]; !ok {
				t.Errorf("check %s declares unknown observation kind %q", m.ID, k)
			}
			used[k] = true
		}
	}
	for k := range finding.ObservationKinds {
		if !used[k] {
			t.Errorf("observation kind %s is not recorded by any check", k)
		}
	}
}
