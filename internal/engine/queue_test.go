package engine_test

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/idle"
	"github.com/adcaudill/yawast2/internal/rules"
)

// steps records what checks did, in order.
type steps struct {
	mu sync.Mutex
	s  []string
}

func (s *steps) add(v string) { s.mu.Lock(); s.s = append(s.s, v); s.mu.Unlock() }

// before reports whether a was recorded before b, both being there.
func (s *steps) before(a, b string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	i, j := slices.Index(s.s, a), slices.Index(s.s, b)
	return i >= 0 && j >= 0 && i < j
}

type queueCheck struct {
	id    string
	phase engine.Phase
	after []string
	prio  int
	run   func(ctx context.Context, env *engine.Env)
}

func (c queueCheck) Meta() engine.Meta {
	return engine.Meta{ID: c.id, Name: c.id, Description: "test fixture", Phase: c.phase, After: c.after, Priority: c.prio}
}

func (c queueCheck) Run(ctx context.Context, env *engine.Env) error {
	c.run(ctx, env)
	return nil
}

type apartCheck struct{ queueCheck }

func (apartCheck) Apart(*engine.Env) bool { return true }

func step(s *steps, d time.Duration) func(string) func(context.Context, *engine.Env) {
	return func(id string) func(context.Context, *engine.Env) {
		return func(context.Context, *engine.Env) {
			s.add(id + " starts")
			time.Sleep(d)
			s.add(id + " ends")
		}
	}
}

// A check starts when those it's After are done, not when all that started
// with them are.
func TestStartsWhenReady(t *testing.T) {
	t.Parallel()
	var s steps
	run := step(&s, 20*time.Millisecond)
	enginetest.Run(t, "http://127.0.0.1:1/", engine.Passive,
		queueCheck{id: "test.quick", phase: engine.PhaseActive, run: run("quick")},
		queueCheck{id: "test.slow", phase: engine.PhaseActive, run: step(&s, 400*time.Millisecond)("slow")},
		queueCheck{id: "test.next", phase: engine.PhaseActive, after: []string{"test.quick"}, run: run("next")},
		queueCheck{id: "test.loop-a", phase: engine.PhaseActive, after: []string{"test.loop-b"}, run: run("a")},
		queueCheck{id: "test.loop-b", phase: engine.PhaseActive, after: []string{"test.loop-a"}, run: run("b")})
	if !s.before("quick ends", "next starts") || !s.before("next ends", "slow ends") || !s.before("a ends", "slow ends") {
		t.Errorf("%q", s.s)
	}
}

// Those that matter most start first, whatever their IDs, and a check they're
// After still comes before them.
func TestPriority(t *testing.T) {
	t.Parallel()
	var s steps
	run := step(&s, time.Millisecond)
	target, _ := url.Parse("http://127.0.0.1:1/")
	checks := []engine.Check{
		queueCheck{id: "test.a", phase: engine.PhaseActive, run: run("a")},
		queueCheck{id: "test.b", phase: engine.PhaseActive, run: run("b")},
		queueCheck{id: "test.y", phase: engine.PhaseActive, prio: 1, run: run("y")},
		queueCheck{id: "test.z", phase: engine.PhaseActive, prio: 2, after: []string{"test.b"}, run: run("z")},
	}
	if _, err := engine.Run(context.Background(), engine.Config{Target: target, Concurrency: 1, Checks: checks}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(s.s, ", "); got != "y starts, y ends, a starts, a ends, b starts, b ends, z starts, z ends" {
		t.Errorf("%s", got)
	}
}

// With a time limit, the checks that matter most are done before the others
// start, but for one they wait for; without one, they run side by side.
func TestPriorityWithLimit(t *testing.T) {
	t.Parallel()
	for _, limited := range []bool{true, false} {
		var s steps
		run := step(&s, 50*time.Millisecond)
		target, _ := url.Parse("http://127.0.0.1:1/")
		ctx := context.Background()
		if limited {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, time.Minute)
			defer cancel()
		}
		if _, err := engine.Run(ctx, engine.Config{Target: target, Concurrency: 4, Checks: []engine.Check{
			queueCheck{id: "test.a", phase: engine.PhaseActive, run: run("a")},
			queueCheck{id: "test.b", phase: engine.PhaseActive, run: run("b")},
			queueCheck{id: "test.z", phase: engine.PhaseActive, prio: 2, after: []string{"test.b"}, run: run("z")},
		}}); err != nil {
			t.Fatal(err)
		}
		if !s.before("b ends", "z starts") || s.before("z ends", "a starts") != limited {
			t.Errorf("limited %v: %q", limited, s.s)
		}
	}
}

// A check on accounts of its own runs beside the attack phases, after what
// it names there; the load phase has the target to itself; and what goes
// after AwaitLast runs last.
func TestApart(t *testing.T) {
	t.Parallel()
	var s steps
	run := step(&s, 20*time.Millisecond)
	var idleSeen bool
	rep := enginetest.Run(t, "http://127.0.0.1:1/", engine.Passive,
		queueCheck{id: "test.analysis", phase: engine.PhaseAnalysis, run: run("analysis")},
		queueCheck{id: "test.first", phase: engine.PhaseActive, run: run("first")},
		queueCheck{id: "test.active", phase: engine.PhaseActive, run: step(&s, 300*time.Millisecond)("active")},
		queueCheck{id: "test.load", phase: engine.PhaseLoad, run: run("load")},
		queueCheck{id: "test.final", phase: engine.PhaseFinal, after: []string{"test.apart"}, run: run("final")},
		queueCheck{id: "test.sessions", phase: engine.PhaseFinal, run: step(&s, 100*time.Millisecond)("sessions")},
		apartCheck{queueCheck{id: "test.apart", phase: engine.PhaseFinal, after: []string{"test.first", "test.load"}, run: func(ctx context.Context, env *engine.Env) {
			s.add("apart starts")
			_ = idle.Sleep(ctx, 600*time.Millisecond, "an email")
			s.add("apart waits")
			env.AwaitLast(ctx, "test.sessions", "test.not-in-the-scan")
			s.add("apart ends")
		}}})
	for _, p := range [][2]string{{"analysis ends", "apart starts"}, {"first ends", "apart starts"}, {"apart starts", "active ends"},
		{"apart waits", "load starts"}, {"load ends", "apart ends"}, {"sessions ends", "apart ends"}, {"apart ends", "final starts"}} {
		if !s.before(p[0], p[1]) {
			t.Errorf("%q isn't before %q: %q", p[0], p[1], s.s)
		}
	}
	idleSeen = rep.Stats.IdleFor["an email"] > 0.1 && rep.Stats.Idle >= rep.Stats.IdleFor["an email"]
	if !idleSeen {
		t.Errorf("idle: %v, for %v", rep.Stats.Idle, rep.Stats.IdleFor)
	}
}

// A waiting check gives its place up: more than the limit start, and those
// at work stay within it.
func TestWaitingGivesUpItsPlace(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	waiting, most, atWork, mostAtWork := 0, 0, 0, 0
	count := func(n *int, top *int, d int) {
		mu.Lock()
		defer mu.Unlock()
		*n += d
		*top = max(*top, *n)
	}
	var checks []engine.Check
	for _, id := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		checks = append(checks, queueCheck{id: "test." + id, phase: engine.PhaseActive, run: func(ctx context.Context, _ *engine.Env) {
			count(&atWork, &mostAtWork, 1)
			time.Sleep(20 * time.Millisecond)
			count(&atWork, &mostAtWork, -1)
			count(&waiting, &most, 1)
			_ = idle.Sleep(ctx, 500*time.Millisecond, "an email")
			count(&waiting, &most, -1)
		}})
	}
	enginetest.Run(t, "http://127.0.0.1:1/", engine.Passive, checks...)
	if most != 8 || mostAtWork > 4 {
		t.Errorf("%d waited at once, want 8; %d worked at once, want 4 at most", most, mostAtWork)
	}
}

// Parts of a check run at once.
func TestTogether(t *testing.T) {
	t.Parallel()
	var s steps
	enginetest.Run(t, "http://127.0.0.1:1/", engine.Passive,
		queueCheck{id: "test.parts", phase: engine.PhaseActive, run: func(ctx context.Context, env *engine.Env) {
			run := step(&s, 100*time.Millisecond)
			env.Together(ctx, func() { run("a")(ctx, env) }, func() { run("b")(ctx, env) })
		}})
	if !s.before("a starts", "b ends") || !s.before("b starts", "a ends") {
		t.Errorf("%q", s.s)
	}
}

// An interrupted scan ends the checks running beside the phases too, and
// returns.
func TestInterruptApart(t *testing.T) {
	t.Parallel()
	catalog, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("http://127.0.0.1:1/")
	ctx, cancel := context.WithCancel(context.Background())
	var s steps
	sleeper := apartCheck{queueCheck{id: "test.sleeps", phase: engine.PhaseFinal, run: func(ctx context.Context, env *engine.Env) {
		_ = env.Rest(ctx, time.Hour, "an hour")
		s.add("woken")
	}}}
	rep, err := engine.Run(ctx, engine.Config{Target: u, Catalog: catalog, Checks: []engine.Check{sleeper,
		queueCheck{id: "test.stops", phase: engine.PhaseLoad, run: func(context.Context, *engine.Env) { cancel() }}}})
	if err == nil || rep.Incomplete == "" || !slices.Equal(s.s, []string{"woken"}) {
		t.Errorf("err %v, incomplete %q, %q", err, rep.Incomplete, s.s)
	}
}

// A check After one that waits for the last phase doesn't hold up the load
// phase, nor does one of an earlier phase wait for it.
func TestAfterParked(t *testing.T) {
	t.Parallel()
	var s steps
	run := step(&s, 10*time.Millisecond)
	done := make(chan struct{})
	go func() {
		defer close(done)
		enginetest.Run(t, "http://127.0.0.1:1/", engine.Passive,
			queueCheck{id: "test.write", phase: engine.PhaseWrite, after: []string{"test.parks"}, run: run("write")},
			queueCheck{id: "test.load", phase: engine.PhaseLoad, run: run("load")},
			apartCheck{queueCheck{id: "test.parks", phase: engine.PhaseFinal, run: func(ctx context.Context, env *engine.Env) {
				env.AwaitLast(ctx)
				s.add("parks ends")
			}}},
			apartCheck{queueCheck{id: "test.follows", phase: engine.PhaseFinal, after: []string{"test.parks"}, run: run("follows")}})
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the scan hangs")
	}
	if !s.before("write ends", "load starts") || !s.before("load ends", "parks ends") || !s.before("parks ends", "follows starts") {
		t.Errorf("%q", s.s)
	}
}

type panicsApart struct{ queueCheck }

func (panicsApart) Apart(*engine.Env) bool { panic("no accounts") }

// A check that panics when asked runs with the last ones.
func TestApartPanics(t *testing.T) {
	t.Parallel()
	var s steps
	enginetest.Run(t, "http://127.0.0.1:1/", engine.Passive,
		queueCheck{id: "test.active", phase: engine.PhaseActive, run: step(&s, 50*time.Millisecond)("active")},
		panicsApart{queueCheck{id: "test.panics", phase: engine.PhaseFinal, run: step(&s, 0)("panics")}})
	if !s.before("active ends", "panics starts") {
		t.Errorf("%q", s.s)
	}
}

// writesCheck is a check declared to write.
type writesCheck struct{ queueCheck }

func (c writesCheck) Meta() engine.Meta {
	m := c.queueCheck.Meta()
	m.Intrusiveness, m.Writes = engine.Intrusive, true
	return m
}

// A check that writes has the site to itself, and doesn't wait for one
// that waits for something else (an email).
func TestWritesAlone(t *testing.T) {
	t.Parallel()
	var s steps
	run := step(&s, 30*time.Millisecond)
	writes := func(id string) engine.Check {
		return writesCheck{queueCheck{id: "test." + id, phase: engine.PhaseActive, run: run(id)}}
	}
	checks := []engine.Check{writes("w1"), writes("w2"),
		queueCheck{id: "test.mail", phase: engine.PhaseActive, run: func(ctx context.Context, _ *engine.Env) {
			_ = idle.Sleep(ctx, 700*time.Millisecond, "an email")
			s.add("mail ends")
		}}}
	// Payloads go after the checks that need records as they were, though
	// this one's ID comes first.
	checks = append(checks, queueCheck{id: "test.a-payloads", phase: engine.PhaseActive, run: func(ctx context.Context, env *engine.Env) {
		defer env.BeginWrites(ctx)()
		run("a-payloads")(ctx, env)
	}})
	for _, id := range []string{"r1", "r2", "r3", "r4", "r5"} {
		checks = append(checks, queueCheck{id: "test." + id, phase: engine.PhaseActive, run: run(id)})
	}
	enginetest.Run(t, "http://127.0.0.1:1/", engine.Intrusive, checks...)
	for _, w := range []string{"w1", "w2"} {
		for _, r := range []string{"r1", "r2", "r3", "r4", "r5"} {
			if !s.before(r+" ends", w+" starts") {
				t.Errorf("%s started before %s was done: %q", w, r, s.s)
			}
		}
		if !s.before(w+" ends", "mail ends") {
			t.Errorf("%s waited for an email: %q", w, s.s)
		}
	}
	if !s.before("w1 ends", "w2 starts") || !s.before("w2 ends", "a-payloads starts") {
		t.Errorf("not in turn: %q", s.s)
	}
}

// A check that panics while it writes doesn't hold the
// others.
func TestWriterPanics(t *testing.T) {
	t.Parallel()
	var s steps
	boom := writesCheck{queueCheck{id: "test.boom", phase: engine.PhaseActive, run: func(context.Context, *engine.Env) { panic("boom") }}}
	target, _ := url.Parse("http://127.0.0.1:1/")
	cat, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	// (enginetest takes a check's failure for the test's.)
	if _, err := engine.Run(context.Background(), engine.Config{Target: target, Level: engine.Intrusive, Catalog: cat, Checks: []engine.Check{boom,
		writesCheck{queueCheck{id: "test.next", phase: engine.PhaseActive, run: step(&s, 0)("next")}}}}); err != nil {
		t.Fatal(err)
	}
	if len(s.s) != 2 {
		t.Errorf("%q", s.s)
	}
}
