package engine

import (
	"context"
	"slices"
	"sync"

	"github.com/adcaudill/yawast2/internal/idle"
)

// gate keeps the checks that change what the site holds from the others.
// A check comparing a page's answers (a boolean condition's, a toggled
// value's) while another stores content that page lists (a new book in a
// sidebar, a comment) takes the content for the payload's effect; and two
// that write at once can have the site undo one's request, or answer it
// with the other's record.
//
// So a phase's checks all send what only reads first, side by side. Those
// with something to write then do, one check at a time, in the same order
// each scan: first those that read a record and put it back (Meta.Writes),
// which payloads left in it would mislead; then the rest, by ID.
type gate struct {
	reading int            // checks in a pass that only reads
	writer  string         // the check in a pass that writes
	waiting map[string]int // the checks waiting to write, and their turn: lowest first
}

// BeginReads marks the check as sending requests that only read, and
// compare answers, until the function it returns is called. It waits for a
// check that writes to be done with it.
func (e *Env) BeginReads(ctx context.Context) (end func()) {
	return e.pass(ctx, "another check's writes", func(q *queue) bool {
		if q.writer != "" {
			return false
		}
		q.reading++
		return true
	}, func(q *queue) { q.reading-- })
}

// BeginWrites marks the check as sending requests that change what the
// site holds, until the function it returns is called. It waits until no
// other check of the phase has reads left to send, or is writing. A check
// must not call it, or BeginReads, again before that function.
func (e *Env) BeginWrites(ctx context.Context) (end func()) {
	id := e.meta.ID
	return e.pass(ctx, "the other checks' tests", func(q *queue) bool {
		if _, ok := q.waiting[id]; !ok {
			if q.waiting == nil {
				q.waiting = map[string]int{}
			}
			q.waiting[id] = q.turn(e.meta)
		}
		if ctx.Err() != nil {
			delete(q.waiting, id)
			return false
		}
		if q.writer != "" || q.reading > 0 || !q.readsDone(id) {
			return false
		}
		for _, t := range q.waiting {
			if t < q.waiting[id] {
				return false
			}
		}
		delete(q.waiting, id)
		q.writer = id
		return true
	}, func(q *queue) { q.writer = "" })
}

// turn is when a check writes, among those waiting to (mu held).
func (q *queue) turn(m Meta) int {
	i := slices.IndexFunc(q.checks, func(c Check) bool { return c.Meta().ID == m.ID })
	if !m.Writes {
		i += len(q.checks)
	}
	return i
}

// pass waits until enter (called with the queue's mu held) says yes, and
// returns what leaves again. A check run on its own (in a test), or
// beside the phases on accounts of its own, passes at once.
func (e *Env) pass(ctx context.Context, reason string, enter func(*queue) bool, leave func(*queue)) (end func()) {
	q := e.queue
	if q == nil {
		return func() {}
	}
	q.mu.Lock()
	apart := q.apart[e.meta.ID]
	entered := !apart && enter(q)
	q.mu.Unlock()
	if apart {
		return func() {}
	}
	if !entered {
		waited := idle.Wait(ctx, reason)
		entered = q.until(ctx, func() bool { return enter(q) })
		waited()
		if !entered {
			return func() {} // the scan was stopped
		}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			q.mu.Lock()
			leave(q)
			q.tell()
			q.mu.Unlock()
		})
	}
}

// readsDone reports whether the phase's checks but id are done, or wait: to
// write themselves, for something other than the target, or for a check
// that does (mu held).
func (q *queue) readsDone(id string) bool {
	for r := range q.running {
		if _, waits := q.waits[r]; r != id && !waits {
			return false
		}
	}
	return !slices.ContainsFunc(q.left, func(c Check) bool {
		return !slices.ContainsFunc(q.deps[c.Meta().ID], func(d string) bool { return !q.done[d] })
	})
}
