package engine_test

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/rules"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// fakeCheck is a configurable check for engine tests.
type fakeCheck struct {
	meta engine.Meta
	run  func(ctx context.Context, env *engine.Env) error
}

func (f fakeCheck) Meta() engine.Meta { return f.meta }
func (f fakeCheck) Run(ctx context.Context, env *engine.Env) error {
	if f.run == nil {
		return nil
	}
	return f.run(ctx, env)
}

const testRule = "http.headers.hsts.missing"

func run(t *testing.T, checks ...engine.Check) (*finding.Report, error) {
	t.Helper()
	cat, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("http://example.test/")
	return engine.Run(context.Background(), engine.Config{Target: u, Checks: checks, Catalog: cat, Level: engine.Safe})
}

func TestPhasesRunInOrderAndShareKB(t *testing.T) {
	key := engine.NewKey[string]("test.value")
	var mu sync.Mutex
	var order []string
	record := func(id string) { mu.Lock(); order = append(order, id); mu.Unlock() }

	producer := fakeCheck{
		meta: engine.Meta{ID: "a.producer", Phase: engine.PhaseRecon},
		run: func(_ context.Context, env *engine.Env) error {
			record("producer")
			engine.Set(env.KB, key, "hello")
			return nil
		},
	}
	consumer := fakeCheck{
		meta: engine.Meta{ID: "a.consumer", Phase: engine.PhaseAnalysis, Rules: []string{testRule}},
		run: func(_ context.Context, env *engine.Env) error {
			record("consumer")
			if v, _ := engine.Get(env.KB, key); v != "hello" {
				return errors.New("fact not visible")
			}
			env.Emit(finding.Finding{RuleID: testRule, Location: finding.Location{URL: "http://example.test/"}})
			env.Emit(finding.Finding{RuleID: testRule, Location: finding.Location{URL: "http://example.test/?x=1"}}) // duplicate
			return nil
		},
	}

	// Registered out of order on purpose.
	rep, err := run(t, consumer, producer)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(order, ",") != "producer,consumer" {
		t.Errorf("order = %v", order)
	}
	if len(rep.Findings) != 1 {
		t.Fatalf("want 1 de-duplicated finding, got %d", len(rep.Findings))
	}
	f := rep.Findings[0]
	if f.Severity != finding.SeverityLow || f.Title == "" || f.CheckID != "a.consumer" || f.Fingerprint == "" {
		t.Errorf("finding not enriched from catalog: %+v", f)
	}
	if len(rep.Rules) != 1 || rep.Rules[0].ID != testRule {
		t.Errorf("report rules = %+v", rep.Rules)
	}
}

func TestUndeclaredRuleFailsCheck(t *testing.T) {
	c := fakeCheck{
		meta: engine.Meta{ID: "a.bad", Phase: engine.PhaseAnalysis},
		run: func(_ context.Context, env *engine.Env) error {
			env.Emit(finding.Finding{RuleID: testRule})
			return nil
		},
	}
	rep, err := run(t, c)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Checks[0].Status != finding.CheckError || len(rep.Findings) != 0 {
		t.Errorf("want check error and no findings, got %+v", rep.Checks[0])
	}
}

func TestPanicIsContained(t *testing.T) {
	c := fakeCheck{
		meta: engine.Meta{ID: "a.panic"},
		run:  func(context.Context, *engine.Env) error { panic("boom") },
	}
	rep, err := run(t, c)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Checks[0].Status != finding.CheckError || !strings.Contains(rep.Checks[0].Reason, "boom") || !rep.Checks[0].Crashed() {
		t.Errorf("got %+v", rep.Checks[0])
	}
	// An error a check returns is a failure, not a crash.
	rep, err = run(t, fakeCheck{meta: engine.Meta{ID: "a.fail"}, run: func(context.Context, *engine.Env) error { return errors.New("refused") }})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Checks[0].Status != finding.CheckError || rep.Checks[0].Crashed() {
		t.Errorf("got %+v", rep.Checks[0])
	}
}

func TestRequiredFailureAbortsLaterPhases(t *testing.T) {
	ran := false
	req := fakeCheck{
		meta: engine.Meta{ID: "a.required", Phase: engine.PhaseRecon, Required: true},
		run:  func(context.Context, *engine.Env) error { return errors.New("unreachable") },
	}
	later := fakeCheck{
		meta: engine.Meta{ID: "a.later", Phase: engine.PhaseActive},
		run:  func(context.Context, *engine.Env) error { ran = true; return nil },
	}
	rep, err := run(t, req, later)
	if err == nil || ran {
		t.Errorf("err = %v, later ran = %v", err, ran)
	}
	if !strings.Contains(rep.Incomplete, "unreachable") {
		t.Errorf("report not marked incomplete: %q", rep.Incomplete)
	}
}

func TestNotes(t *testing.T) {
	c := fakeCheck{
		meta: engine.Meta{ID: "a.noted"},
		run: func(_ context.Context, env *engine.Env) error {
			env.Note("stopped at the limit")
			return nil
		},
	}
	rep, err := run(t, c)
	if err != nil {
		t.Fatal(err)
	}
	if n := rep.Checks[0].Notes; len(n) != 1 || n[0] != "stopped at the limit" || rep.Incomplete != "" {
		t.Errorf("notes = %v, incomplete = %q", n, rep.Incomplete)
	}
}

func TestSelection(t *testing.T) {
	mk := func(id string, lvl engine.Intrusiveness, tags ...string) engine.Check {
		return fakeCheck{meta: engine.Meta{ID: id, Intrusiveness: lvl, Tags: tags}}
	}
	all := []engine.Check{
		mk("http.headers", engine.Passive, "headers"),
		mk("http.cookies", engine.Passive, "cookies"),
		mk("inject.sqli.error", engine.Safe, "injection"),
		mk("inject.sqli.time", engine.Intrusive, "injection"),
		fakeCheck{meta: engine.Meta{ID: "http.backups", Intrusiveness: engine.Safe, OptIn: true}},
	}
	ids := func(cs []engine.Check) string {
		var s []string
		for _, c := range cs {
			s = append(s, c.Meta().ID)
		}
		return strings.Join(s, ",")
	}

	tests := []struct {
		name string
		sel  engine.Selection
		want string
		skip int
	}{
		{"level caps", engine.Selection{MaxIntrusiveness: engine.Safe}, "http.headers,http.cookies,inject.sqli.error", 2},
		{"include glob", engine.Selection{Include: []string{"http.*"}, MaxIntrusiveness: engine.Intrusive}, "http.headers,http.cookies", 1},
		{"exclude", engine.Selection{Exclude: []string{"inject.*"}, MaxIntrusiveness: engine.Intrusive}, "http.headers,http.cookies", 1},
		{"tags", engine.Selection{Tags: []string{"injection"}, MaxIntrusiveness: engine.Passive}, "", 2},
		{"enable opt-in", engine.Selection{Enable: []string{"http.back*"}, MaxIntrusiveness: engine.Safe},
			"http.headers,http.cookies,inject.sqli.error,http.backups", 1},
		{"include opt-in by exact ID", engine.Selection{Include: []string{"http.backups"}, MaxIntrusiveness: engine.Safe}, "http.backups", 0},
		{"enabled opt-in still capped by level", engine.Selection{Enable: []string{"http.backups"}, MaxIntrusiveness: engine.Passive},
			"http.headers,http.cookies", 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			run, skipped, err := tt.sel.Select(all)
			if err != nil {
				t.Fatal(err)
			}
			if got := ids(run); got != tt.want || len(skipped) != tt.skip {
				t.Errorf("run = %q (want %q), skipped = %d (want %d)", got, tt.want, len(skipped), tt.skip)
			}
		})
	}

	if _, _, err := (engine.Selection{Include: []string{"["}}).Select(all); err == nil {
		t.Error("expected error for invalid pattern")
	}
}

type eventRecorder struct {
	mu     sync.Mutex
	events []finding.Event
}

func (r *eventRecorder) OnEvent(ev finding.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, ev)
}

func TestObservations(t *testing.T) {
	observe := func(kinds []string, obs ...finding.Observation) fakeCheck {
		return fakeCheck{
			meta: engine.Meta{ID: "a.observer", Observes: kinds},
			run: func(_ context.Context, env *engine.Env) error {
				for _, o := range obs {
					env.Observe(o)
				}
				return nil
			},
		}
	}
	cat, _ := rules.Default()
	u, _ := url.Parse("http://example.test/")
	rec := &eventRecorder{}
	c := observe([]string{"technology"},
		finding.Observation{Kind: "technology", Subject: "nginx", Value: "1.31.10"},
		finding.Observation{Kind: "technology", Subject: "PHP", Value: "8.4.1"},
		finding.Observation{Kind: "technology", Subject: "nginx", Value: "1.31.10"}, // repeat
	)
	rep, err := engine.Run(context.Background(), engine.Config{Target: u, Checks: []engine.Check{c}, Catalog: cat,
		Level: engine.Safe, Observer: rec})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Observations) != 2 || rep.Observations[0].Subject != "PHP" || rep.Observations[1].CheckID != "a.observer" {
		t.Errorf("observations (sorted, de-duplicated, attributed): %+v", rep.Observations)
	}
	n := 0
	for _, ev := range rec.events {
		if ev.Type == finding.EventObservation && ev.Observation != nil {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d observation events, want 2", n)
	}

	for name, c := range map[string]fakeCheck{
		"undeclared": observe(nil, finding.Observation{Kind: "technology", Subject: "x"}),
		"unknown":    observe([]string{"made-up"}, finding.Observation{Kind: "made-up", Subject: "x"}),
	} {
		rep, err := run(t, c)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Checks[0].Status != finding.CheckError || len(rep.Observations) != 0 {
			t.Errorf("%s kind: status %s, %d observations", name, rep.Checks[0].Status, len(rep.Observations))
		}
	}
}

func TestRequiresNotApplicable(t *testing.T) {
	engine.SetApplicability(func(_ *engine.Env, r engine.Requirement) (bool, string) {
		return r.Names[0] == "php", "language is aspnet (test)"
	})
	defer engine.SetApplicability(nil)

	ran := map[string]bool{}
	var mu sync.Mutex
	check := func(id string, needs string) fakeCheck {
		return fakeCheck{
			meta: engine.Meta{ID: id, Phase: engine.PhaseActive,
				Requires: []engine.Requirement{{Dimension: "language", Names: []string{needs}}}},
			run: func(context.Context, *engine.Env) error { mu.Lock(); ran[id] = true; mu.Unlock(); return nil },
		}
	}
	cat, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("http://example.test/")
	rep, err := engine.Run(context.Background(), engine.Config{
		Target: u, Catalog: cat, Level: engine.Safe,
		Checks:   []engine.Check{check("a.php", "php"), check("a.java", "java"), check("a.named", "php")},
		Explicit: map[string]bool{"a.named": true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if ran["a.php"] || !ran["a.java"] || !ran["a.named"] {
		t.Errorf("ran = %v", ran)
	}
	for _, c := range rep.Checks {
		if c.ID == "a.php" && (c.Status != finding.CheckSkipped || !strings.Contains(c.Reason, "not applicable: needs language php, and language is aspnet")) {
			t.Errorf("a.php: %s %q", c.Status, c.Reason)
		}
	}
}

func TestDangerousLevel(t *testing.T) {
	if lv, err := engine.ParseIntrusiveness("Dangerous"); err != nil || lv != engine.Dangerous || lv.String() != "dangerous" {
		t.Fatalf("parse: %v %v", lv, err)
	}
	danger := fakeCheck{meta: engine.Meta{ID: "apps.crash", Intrusiveness: engine.Dangerous}}
	for _, c := range []struct {
		sel  engine.Selection
		runs bool
	}{
		{engine.Selection{MaxIntrusiveness: engine.Intrusive}, false},
		// Naming it exactly does not lift the level cap.
		{engine.Selection{Include: []string{"apps.crash"}, MaxIntrusiveness: engine.Intrusive}, false},
		{engine.Selection{Enable: []string{"apps.crash"}, MaxIntrusiveness: engine.Intrusive}, false},
		{engine.Selection{MaxIntrusiveness: engine.Dangerous}, true},
	} {
		got, _, err := c.sel.Select([]engine.Check{danger})
		if err != nil || (len(got) == 1) != c.runs {
			t.Errorf("%+v: %d selected, %v", c.sel, len(got), err)
		}
	}
	rep, err := run(t)
	if err != nil || rep.Level != "safe" {
		t.Errorf("report level: %q %v", rep.Level, err)
	}
}

func TestAffectsNotApplicable(t *testing.T) {
	engine.SetVersionApplicability(func(_ *engine.Env, as []engine.Affected) (bool, string) {
		return as[0].Product == "fixed", "affects fixed 1.0, and the target's is 2.0 (test)"
	})
	defer engine.SetVersionApplicability(nil)
	ran := map[string]bool{}
	var mu sync.Mutex
	check := func(id, product string) fakeCheck {
		return fakeCheck{
			meta: engine.Meta{ID: id, Phase: engine.PhaseActive,
				Affects: []engine.Affected{{Product: product, Versions: []string{"1.0"}}}},
			run: func(context.Context, *engine.Env) error { mu.Lock(); ran[id] = true; mu.Unlock(); return nil },
		}
	}
	cat, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("http://example.test/")
	rep, err := engine.Run(context.Background(), engine.Config{
		Target: u, Catalog: cat, Level: engine.Safe,
		Checks:   []engine.Check{check("v.fixed", "fixed"), check("v.unknown", "unknown"), check("v.named", "fixed")},
		Explicit: map[string]bool{"v.named": true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if ran["v.fixed"] || !ran["v.unknown"] || !ran["v.named"] {
		t.Errorf("ran = %v", ran)
	}
	for _, c := range rep.Checks {
		if c.ID == "v.fixed" && (c.Status != finding.CheckSkipped || c.Reason != "not applicable: affects fixed 1.0, and the target's is 2.0 (test) (--stack off runs it)") {
			t.Errorf("v.fixed: %s %q", c.Status, c.Reason)
		}
	}
}

// TestDuplicateKeepsMostConfident: the same finding reported again with more
// confidence (an in-band SSRF's firm, then its out-of-band lookup's
// certain) is kept once, as the more confident report; less confident
// repeats change nothing.
func TestDuplicateKeepsMostConfident(t *testing.T) {
	c := fakeCheck{
		meta: engine.Meta{ID: "a.reporter", Phase: engine.PhaseAnalysis, Rules: []string{testRule}},
		run: func(_ context.Context, env *engine.Env) error {
			loc := finding.Location{URL: "http://example.test/?u=1", Parameter: "u"}
			env.Emit(finding.Finding{RuleID: testRule, Confidence: finding.ConfidenceFirm, Location: loc})
			env.Emit(finding.Finding{RuleID: testRule, Confidence: finding.ConfidenceCertain, Location: loc})
			env.Emit(finding.Finding{RuleID: testRule, Confidence: finding.ConfidenceTentative, Location: loc})
			return nil
		},
	}
	rep, err := run(t, c)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].Confidence != finding.ConfidenceCertain {
		t.Errorf("findings: %+v", rep.Findings)
	}
}
