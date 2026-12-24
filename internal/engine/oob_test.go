package engine_test

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/oob"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
	"github.com/adcaudill/yawast2/internal/rules"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// TestOOBFinding: a check's out-of-band payload host, reached after the
// check has ended, makes the check's finding (counted in its result), and
// the report says what the session did. Without a session, a check gets no
// host.
func TestOOBFinding(t *testing.T) {
	srv := oobtest.New()
	defer srv.Close()
	ctx := context.Background()
	client, err := oob.Register(ctx, srv.URL, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	var host string
	check := fakeCheck{
		meta: engine.Meta{ID: "a.oob", Phase: engine.PhaseActive, Rules: []string{testRule}},
		run: func(_ context.Context, env *engine.Env) error {
			var ok bool
			host, ok = env.OOBHost(func(is []oob.Interaction) (finding.Finding, bool) {
				return finding.Finding{RuleID: testRule, Location: finding.Location{URL: "http://example.test/"},
					Evidence: finding.Evidence{Data: map[string]string{"from": is[0].RemoteAddress}}}, true
			})
			if !ok {
				t.Error("no host with a session")
			}
			return nil
		},
	}
	// The target reaches the host after the check is done.
	late := fakeCheck{
		meta: engine.Meta{ID: "b.late", Phase: engine.PhaseFinal},
		run: func(context.Context, *engine.Env) error {
			srv.Hit(host, "dns", "198.51.100.7", "")
			return nil
		},
	}
	cat, _ := rules.Default()
	u, _ := url.Parse("http://example.test/")
	rep, err := engine.Run(ctx, engine.Config{Target: u, Checks: []engine.Check{check, late}, Catalog: cat, Level: engine.Safe,
		Settings: engine.Settings{OOB: oob.NewSession(client, 50*time.Millisecond), OOBWait: 300 * time.Millisecond}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].CheckID != "a.oob" || rep.Findings[0].Evidence.Data["from"] != "198.51.100.7" {
		t.Fatalf("findings: %+v", rep.Findings)
	}
	for _, c := range rep.Checks {
		if c.ID == "a.oob" && c.Findings != 1 {
			t.Errorf("a.oob counted %d findings", c.Findings)
		}
	}
	if st := rep.Stats.OOB; st == nil || st.Payloads != 1 || st.Matched != 1 {
		t.Errorf("stats: %+v", rep.Stats.OOB)
	}

	none := fakeCheck{meta: engine.Meta{ID: "c.none", Phase: engine.PhaseActive}, run: func(_ context.Context, env *engine.Env) error {
		if _, ok := env.OOBHost(func([]oob.Interaction) (finding.Finding, bool) { return finding.Finding{}, false }); ok {
			t.Error("a host without a session")
		}
		return nil
	}}
	if _, err := run(t, none); err != nil {
		t.Fatal(err)
	}
}

// TestAtEnd: what a check left for the end of the scan is done after the
// wait for interactions, on an interrupted scan too, and its note is the
// check's.
func TestAtEnd(t *testing.T) {
	for _, interrupted := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		done := false
		check := fakeCheck{
			meta: engine.Meta{ID: "a.leaves", Phase: engine.PhaseActive},
			run: func(_ context.Context, env *engine.Env) error {
				env.AtEnd(func(ctx context.Context) string {
					done = ctx.Err() == nil
					return "put back"
				})
				if interrupted {
					cancel()
				}
				return nil
			},
		}
		early := false
		last := fakeCheck{
			meta: engine.Meta{ID: "b.last", Phase: engine.PhaseFinal},
			run:  func(context.Context, *engine.Env) error { early = done; return nil },
		}
		cat, _ := rules.Default()
		u, _ := url.Parse("http://example.test/")
		rep, _ := engine.Run(ctx, engine.Config{Target: u, Checks: []engine.Check{check, last}, Catalog: cat, Level: engine.Safe})
		cancel()
		if !done || early {
			t.Errorf("interrupted %v: done %v, before the last check %v", interrupted, done, early)
		}
		for _, c := range rep.Checks {
			if c.ID == "a.leaves" && (len(c.Notes) != 1 || c.Notes[0] != "put back") {
				t.Errorf("interrupted %v: notes %v", interrupted, c.Notes)
			}
		}
	}
}
