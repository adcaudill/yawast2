package engine

import (
	"context"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/adcaudill/yawast2/internal/idle"
)

// Apart is a check of PhaseFinal that may work on accounts of its own,
// with sessions of its own: nothing it does shows in the scan's session,
// or in the accounts other checks sign in to. With Apart true, asked when
// PhaseAnalysis is done, it runs beside the phases that follow, rather
// than after them all: such checks mostly wait (for emails, for the next
// one-time code), and the scan has work to do meanwhile.
//
// Its After then holds for checks of any phase it may name (one that signs
// in to the same accounts), but those of PhaseLoad and PhaseFinal that
// aren't apart themselves: what must come after those goes after AwaitLast.
type Apart interface {
	Apart(env *Env) bool
}

// queue decides when each check runs: once the checks it's After are done,
// and fewer than Concurrency are at work.
type queue struct {
	r      *runner
	checks []Check
	limit  int

	mu      sync.Mutex
	changed chan struct{} // closed, and replaced, on every change
	done    map[string]bool
	apart   map[string]bool     // running beside the phases, or to
	working int                 // checks at work: running, and not waiting; apart ones not counted
	beside  int                 // apart checks not done
	parked  map[string]bool     // apart checks waiting for the last phase (AwaitLast)
	needs   map[string][]string // what each apart check is After
	busy    int                 // checks of either kind at work
	waits   map[string]string   // what each waiting check waits for
	final   bool                // PhaseFinal has begun
	left    []Check             // the phase's checks not started
	deps    map[string][]string // what each of them waits for
	running map[string]bool     // the phase's checks started, and not done
	gate                        // who reads and writes (see gate.go)
}

func newQueue(r *runner, checks []Check) *queue {
	return &queue{r: r, checks: checks, limit: r.cfg.Concurrency, changed: make(chan struct{}),
		done: map[string]bool{}, apart: map[string]bool{}, waits: map[string]string{},
		parked: map[string]bool{}, running: map[string]bool{}}
}

// tell wakes whoever waits on a change (mu held).
func (q *queue) tell() {
	close(q.changed)
	q.changed = make(chan struct{})
}

// until waits until ok (called with mu held) or ctx ends, and reports which.
func (q *queue) until(ctx context.Context, ok func() bool) bool {
	for {
		q.mu.Lock()
		if ok() {
			q.mu.Unlock()
			return true
		}
		ch := q.changed
		q.mu.Unlock()
		select {
		case <-ctx.Done():
			return false
		case <-ch:
		}
	}
}

// batch is the phase's checks, without those that run apart.
func (q *queue) batch(phase Phase) []Check {
	q.mu.Lock()
	defer q.mu.Unlock()
	var out []Check
	for _, c := range q.checks {
		if m := c.Meta(); m.Phase == phase && !q.apart[m.ID] {
			out = append(out, c)
		}
	}
	return out
}

func (q *queue) has(phase Phase) bool { return len(q.batch(phase)) > 0 }

// runPhase runs the phase's checks, each once those it's After are done:
// the phase's own, and those running apart.
func (q *queue) runPhase(ctx context.Context, phase Phase) {
	batch := q.batch(phase)
	slices.SortStableFunc(batch, func(a, b Check) int { return b.Meta().Priority - a.Meta().Priority })
	var leads []string
	in := map[string]bool{}
	for _, c := range batch {
		in[c.Meta().ID] = true
		if c.Meta().Leads {
			leads = append(leads, c.Meta().ID)
		}
	}
	deps := map[string][]string{}
	for _, c := range batch {
		m := c.Meta()
		after := slices.Clone(m.After)
		if !m.Leads {
			after = append(after, leads...)
		}
		// An apart check may wait for PhaseFinal itself: only that waits
		// for one.
		deps[m.ID] = slices.DeleteFunc(after, func(id string) bool { return !in[id] && (phase != PhaseFinal || !q.apart[id]) })
	}
	if _, limited := ctx.Deadline(); limited {
		// With a time limit, the checks that matter most are done with the
		// forms that write, too, before the others start: those would hold
		// their writes back until every check has read (see gate), which a
		// slow site never gets to.
		var first []string
		for _, c := range batch {
			if c.Meta().Priority > 0 {
				first = append(first, c.Meta().ID)
			}
		}
		needed := map[string]bool{} // by one of them, so not to wait
		var need func(id string)
		need = func(id string) {
			if !needed[id] {
				needed[id] = true
				for _, d := range deps[id] {
					need(d)
				}
			}
		}
		for _, id := range first {
			need(id)
		}
		for id := range deps {
			if !needed[id] {
				deps[id] = append(deps[id], first...)
			}
		}
	}
	breakCycles(batch, deps)
	q.run(ctx, batch, deps, false)
}

// startApart starts the checks that say they can run beside the phases.
func (q *queue) startApart(ctx context.Context) {
	if q.limit < 2 {
		return
	}
	var batch []Check
	early := map[string]bool{} // checks done before PhaseLoad
	for _, c := range q.checks {
		m := c.Meta()
		if m.Phase < PhaseLoad {
			early[m.ID] = true
		}
		a, ok := c.(Apart)
		if !ok || m.Phase != PhaseFinal {
			continue
		}
		env := &Env{Target: q.r.cfg.Target, Settings: q.r.cfg.Settings, HTTP: q.r.cfg.HTTP, KB: q.r.kb, Log: q.r.cfg.Log.With("check", m.ID),
			level: q.r.cfg.Level, meta: m}
		if q.asksApart(a, env) {
			batch = append(batch, c)
		}
	}
	q.mu.Lock()
	deps := map[string][]string{}
	for _, c := range batch {
		q.apart[c.Meta().ID] = true
	}
	q.beside = len(batch)
	for _, c := range batch {
		m := c.Meta()
		deps[m.ID] = slices.DeleteFunc(slices.Clone(m.After), func(id string) bool { return !early[id] && !q.apart[id] })
	}
	breakCycles(batch, deps)
	q.needs = deps
	q.mu.Unlock()
	for _, c := range batch {
		q.r.cfg.Log.Debug("check runs beside the others, on accounts of its own", "check", c.Meta().ID)
	}
	go q.run(ctx, batch, deps, true)
}

// asksApart is a's answer; one that panics runs with the last checks, where
// a panic is recorded.
func (q *queue) asksApart(a Apart, env *Env) (apart bool) {
	defer func() {
		if p := recover(); p != nil {
			env.Log.Error("check panicked, asked whether it runs beside the others", "panic", p)
			apart = false
		}
	}()
	return a.Apart(env)
}

// breakCycles drops what the checks of a cycle wait for each other for:
// they run together.
func breakCycles(batch []Check, deps map[string][]string) {
	in := map[string]bool{}
	for _, c := range batch {
		in[c.Meta().ID] = true
	}
	for len(in) > 0 {
		var free []string
		for id := range in {
			if !slices.ContainsFunc(deps[id], func(d string) bool { return in[d] }) {
				free = append(free, id)
			}
		}
		if len(free) == 0 {
			for id := range in {
				deps[id] = slices.DeleteFunc(deps[id], func(d string) bool { return in[d] })
			}
			return
		}
		for _, id := range free {
			delete(in, id)
		}
	}
}

// run starts each check of batch, in order, once those it waits for are
// done and one more may work, and returns when all are done or, with ctx
// ended, when those that started are.
func (q *queue) run(ctx context.Context, batch []Check, deps map[string][]string, apart bool) {
	var wg sync.WaitGroup
	defer wg.Wait()
	left := slices.Clone(batch)
	if !apart {
		q.mu.Lock()
		q.left, q.deps = left, deps
		q.mu.Unlock()
	}
	for len(left) > 0 {
		var next Check
		ok := q.until(ctx, func() bool {
			if !apart && q.working >= q.limit {
				return false
			}
			i := slices.IndexFunc(left, func(c Check) bool {
				return !slices.ContainsFunc(deps[c.Meta().ID], func(d string) bool { return !q.done[d] })
			})
			if i < 0 {
				return false
			}
			next = left[i]
			left = slices.Delete(left, i, i+1)
			q.busy++
			if !apart {
				q.left = left
				q.running[next.Meta().ID] = true
				q.working++
			}
			q.account()
			return true
		})
		if !ok {
			break
		}
		wg.Go(func() {
			q.r.runCheck(ctx, next, q)
			q.mu.Lock()
			q.busy--
			if apart {
				q.beside--
			} else {
				q.working--
				delete(q.running, next.Meta().ID)
			}
			q.done[next.Meta().ID] = true
			q.account()
			q.tell()
			q.mu.Unlock()
		})
	}
	if apart && len(left) > 0 {
		q.mu.Lock()
		q.beside -= len(left)
		q.tell()
		q.mu.Unlock()
	}
}

// join waits for the checks running apart: all of them, or, with parked,
// but those that wait for the last phase, and those After them.
func (q *queue) join(parked bool) {
	q.until(context.Background(), func() bool {
		if q.beside == 0 || !parked {
			return q.beside == 0
		}
		for id := range q.apart {
			if !q.done[id] && !q.held(id) {
				return false
			}
		}
		return true
	})
}

// held reports whether an apart check waits for the last phase, or for a
// check that does (mu held; needs has no cycles).
func (q *queue) held(id string) bool {
	return q.parked[id] || slices.ContainsFunc(q.needs[id], func(d string) bool { return !q.done[d] && q.held(d) })
}

// last says PhaseFinal begins.
func (q *queue) last() {
	q.mu.Lock()
	q.final = true
	q.tell()
	q.mu.Unlock()
}

// checkSlot is a running check's place among those at work: given up while
// it waits. It's taken back at once, over the limit if need be: a
// one-time code, once there, doesn't keep.
type checkSlot struct {
	q  *queue
	id string
}

func (s *checkSlot) Idle(reason string) { s.move(-1, reason) }
func (s *checkSlot) Busy()              { s.move(1, "") }

func (s *checkSlot) move(n int, reason string) {
	s.q.mu.Lock()
	defer s.q.mu.Unlock()
	s.q.busy += n
	if !s.q.apart[s.id] {
		s.q.working += n
	}
	if n < 0 {
		s.q.waits[s.id] = reason
	} else {
		delete(s.q.waits, s.id)
	}
	s.q.account()
	s.q.tell()
}

// account adds to the scan's idle time when no check is at work and some
// wait (mu held).
func (q *queue) account() {
	reason := ""
	if q.busy == 0 {
		for _, w := range q.waits {
			if reason == "" || w < reason {
				reason = w
			}
		}
	}
	q.r.idle.update(reason)
}

// AwaitLast has a check that may run beside the phases (Apart) wait until
// PhaseFinal, and for the checks named, if they're in the scan: for the
// part of it others must not run beside or after, such as wrong codes by
// the dozen, for which a site may refuse the scan's address.
func (e *Env) AwaitLast(ctx context.Context, after ...string) {
	q := e.queue
	if q == nil {
		return
	}
	in := map[string]bool{}
	for _, c := range q.checks {
		in[c.Meta().ID] = true
	}
	ready := func() bool {
		return q.final && !slices.ContainsFunc(after, func(id string) bool { return in[id] && !q.done[id] })
	}
	q.mu.Lock()
	now := ready()
	q.mu.Unlock()
	if now {
		return
	}
	defer q.park(e.meta.ID)()
	defer idle.Wait(ctx, "the other checks")()
	q.until(ctx, ready)
}

// Rest is idle.Sleep for a wait so long that the load phase shouldn't hold
// off for it.
func (e *Env) Rest(ctx context.Context, d time.Duration, reason string) error {
	if e.queue != nil {
		defer e.queue.park(e.meta.ID)()
	}
	return idle.Sleep(ctx, d, reason)
}

// Last reports whether the checks running now are the last (PhaseFinal):
// those that attack the target are done.
func (e *Env) Last() bool {
	if e.queue == nil {
		return true
	}
	e.queue.mu.Lock()
	defer e.queue.mu.Unlock()
	return e.queue.final
}

// park says that an apart check, until the function returned is called,
// is none the load phase needs to wait for.
func (q *queue) park(id string) func() {
	set := func(v bool) {
		q.mu.Lock()
		defer q.mu.Unlock()
		if v {
			q.parked[id] = true
		} else {
			delete(q.parked, id)
		}
		q.tell()
	}
	q.mu.Lock()
	apart := q.apart[id]
	q.mu.Unlock()
	if !apart {
		return func() {}
	}
	set(true)
	return func() { set(false) }
}

// Parallel reports whether Together runs parts at once, so that one may
// wait for another.
func (e *Env) Parallel() bool { return e.queue == nil || e.queue.limit > 1 }

// Spare lends a check that has several tests to make at once a place among
// those at work, when no check needs it: none is ready to start, and fewer
// than --concurrency are at work. ok is false when there's none; done gives
// it back, which a check does after each test, for another to start.
func (e *Env) Spare(ctx context.Context) (done func(), ok bool) {
	q := e.queue
	if q == nil {
		return nil, false
	}
	q.mu.Lock()
	if ctx.Err() != nil || q.apart[e.meta.ID] || q.working >= q.limit || q.startable() {
		q.mu.Unlock()
		return nil, false
	}
	q.working++
	q.busy++
	q.account()
	q.mu.Unlock()
	left := idle.Join(ctx) // not with mu held: it may tell the queue
	return sync.OnceFunc(func() {
		left()
		q.mu.Lock()
		defer q.mu.Unlock()
		q.working--
		q.busy--
		q.account()
		q.tell()
	}), true
}

// Concurrency is how many checks, or tests of one, may be at work at once.
func (e *Env) Concurrency() int {
	if e.queue == nil {
		return 1
	}
	return e.queue.limit
}

// startable reports whether a check of the phase waits only for a place
// (mu held).
func (q *queue) startable() bool {
	return slices.ContainsFunc(q.left, func(c Check) bool {
		return !slices.ContainsFunc(q.deps[c.Meta().ID], func(d string) bool { return !q.done[d] })
	})
}

// Together runs parts of a check at once, each on accounts and tabs of its
// own, and waits for them; one after the other when the scan runs one
// check at a time (--concurrency 1).
func (e *Env) Together(ctx context.Context, parts ...func()) {
	if !e.Parallel() {
		for _, f := range parts {
			f()
		}
		return
	}
	idle.Together(ctx, parts...)
}

// idleTime adds up how long no check was at work, by what those that
// waited were waiting for.
type idleTime struct {
	mu     sync.Mutex
	since  time.Time // zero: a check is at work
	reason string
	total  map[string]time.Duration
}

// update says what the scan is idle for from now on; "" when it isn't.
func (i *idleTime) update(reason string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if !i.since.IsZero() {
		i.addLocked(i.reason, time.Since(i.since))
		i.since = time.Time{}
	}
	if reason != "" {
		i.since, i.reason = time.Now(), reason
	}
}

// seconds is the idle time by reason, and in all, without what rounds to
// nothing.
func (i *idleTime) seconds() (by map[string]float64, all float64) {
	i.mu.Lock()
	defer i.mu.Unlock()
	for r, d := range i.total {
		if s := math.Round(d.Seconds()*10) / 10; s > 0 {
			if by == nil {
				by = map[string]float64{}
			}
			by[r] = s
			all += s
		}
	}
	return by, math.Round(all*10) / 10
}

func (i *idleTime) add(reason string, d time.Duration) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.addLocked(reason, d)
}

func (i *idleTime) addLocked(reason string, d time.Duration) {
	if i.total == nil {
		i.total = map[string]time.Duration{}
	}
	i.total[reason] += d
}
