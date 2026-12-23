package all_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	_ "github.com/adcaudill/yawast2/checks/all"
	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/inbox"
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

// TestEscalationsDeclared: a check that does more at a higher level says
// so (Meta.Escalates), for the site's page of what each level runs. A
// check's own file testing for a level above its own (env.Allows) must
// declare an escalation at that level, and every escalation is to a level
// above the check's, with what it adds.
func TestEscalationsDeclared(t *testing.T) {
	files := map[string]string{} // check ID -> the file declaring it
	_ = filepath.WalkDir("..", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, _ := os.ReadFile(p) //nolint:gosec // the repository's own source files
		for _, m := range regexp.MustCompile(`ID:\s+"([a-z0-9.-]+)",`).FindAllSubmatch(b, -1) {
			files[string(m[1])] = string(b)
		}
		return nil
	})
	allows := regexp.MustCompile(`Allows\(engine\.(Safe|Intrusive|Dangerous)\)`)
	for _, c := range engine.Registered() {
		m := c.Meta()
		declared := map[engine.Intrusiveness]bool{}
		for _, e := range m.Escalates {
			if e.Level <= m.Intrusiveness || strings.TrimSpace(e.Adds) == "" {
				t.Errorf("%s: escalation to %s from %s: %q", m.ID, e.Level, m.Intrusiveness, e.Adds)
			}
			declared[e.Level] = true
		}
		for _, a := range allows.FindAllStringSubmatch(files[m.ID], -1) {
			lvl, _ := engine.ParseIntrusiveness(strings.ToLower(a[1]))
			if lvl > m.Intrusiveness && !declared[lvl] {
				t.Errorf("%s (%s) does more at %s but declares no escalation to it", m.ID, m.Intrusiveness, lvl)
			}
		}
	}
}

// The engine asks every check that may run beside the others before it
// runs: on a scan without accounts, or with an empty auth section, too.
func TestApartWithoutAccounts(t *testing.T) {
	n := 0
	for _, c := range engine.Registered() {
		a, ok := c.(engine.Apart)
		if !ok {
			continue
		}
		n++
		if c.Meta().Phase != engine.PhaseFinal {
			t.Errorf("%s: only PhaseFinal's checks run beside the others", c.Meta().ID)
		}
		_ = a.Apart(&engine.Env{}) // doesn't panic
		_ = a.Apart(&engine.Env{Settings: engine.Settings{Auth: &auth.Config{}}})
		_ = a.Apart(&engine.Env{Settings: engine.Settings{Auth: &auth.Config{Register: &auth.Register{TOTP: true}}, Inbox: &inbox.Inbox{}}})
	}
	if n < 5 {
		t.Errorf("%d checks may run beside the others, want 5 or more", n)
	}
}
