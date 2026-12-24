package engine

import (
	"context"
	"slices"
	"strings"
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
// with something to write then do, in the same order each scan: first
// those that read a record and put it back (Meta.Writes), which payloads
// left in it would mislead; then the rest, by ID. They write one check at
// a time, but for those whose writes are known to touch different parts of
// the site (Area), which go on side by side.
type gate struct {
	reading int              // checks in a pass that only reads
	writers map[string]*Area // the checks in a pass that writes, and where (nil: anywhere)
	wrote   map[string]bool  // checks that are done reading: they have begun to write
	waiting map[string]turn  // the checks waiting to write
	// shared is the client's count of conflicts when checks first wrote
	// side by side; alone says they made too many, and no longer do.
	shared int64
	began  bool
	alone  bool
}

// turn is a waiting check's place among those that write (lowest first),
// and where it would, any of them (nil: anywhere).
type turn struct {
	at    int
	areas []*Area
}

// Area is the part of the site an edit form's requests touch, where it's
// known (storing's map): the record it edits, and where that's shown.
type Area struct {
	Path    string          // the form's action
	Same    map[string]bool // actions of other forms that edit the same record
	Answers map[string]bool // the pages its answers are made of
	Shows   map[string]bool // the pages that show what it stores
}

// Apart reports whether writes in a and in b can't be seen in each other's
// answers. nil is anywhere.
func (a *Area) Apart(b *Area) bool {
	if a == nil || b == nil || a.Same[b.Path] || b.Same[a.Path] || within(a.Path, b.Path) || within(b.Path, a.Path) {
		return false
	}
	for p := range a.Answers {
		if b.Shows[p] {
			return false
		}
	}
	for p := range b.Answers {
		if a.Shows[p] {
			return false
		}
	}
	return true
}

// within reports whether path is outer, or under it: a record's address may
// hold its parent's name (/books/lab/page/one), which an edit changes.
func within(path, outer string) bool {
	outer = strings.TrimSuffix(outer, "/")
	return path == outer || strings.HasPrefix(path, outer+"/")
}

// maxShareConflicts is how many requests may lose to another in the
// database before checks write one at a time again.
const maxShareConflicts = 3

// BeginReads marks the check as sending requests that only read, and
// compare answers, until the function it returns is called. It waits for a
// check that writes to be done with it.
func (e *Env) BeginReads(ctx context.Context) (end func()) {
	return e.pass(ctx, "another check's writes", func(q *queue) bool {
		if len(q.writers) > 0 {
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
	_, end = e.BeginWritesIn(ctx, nil)
	return end
}

// BeginWritesIn is BeginWrites for a check with writes to send in each of
// areas: it waits until it can write in one, as others write elsewhere,
// and says which (its index).
func (e *Env) BeginWritesIn(ctx context.Context, areas ...*Area) (in int, end func()) {
	if len(areas) == 0 {
		areas = []*Area{nil}
	}
	id := e.meta.ID
	end = e.pass(ctx, "the other checks' tests", func(q *queue) bool {
		if _, ok := q.waiting[id]; !ok {
			if q.waiting == nil {
				q.waiting, q.writers, q.wrote = map[string]turn{}, map[string]*Area{}, map[string]bool{}
			}
			q.waiting[id] = turn{at: q.turn(e.meta), areas: areas}
		}
		if ctx.Err() != nil {
			delete(q.waiting, id)
			return false
		}
		if q.reading > 0 || !q.readsDone(id) {
			return false
		}
		if q.began && !q.alone && e.HTTP != nil && e.HTTP.Conflicts()-q.shared >= maxShareConflicts {
			q.alone = true
			e.Log.Debug("checks write one at a time from here: the site's database undid some of the requests sent side by side")
		}
		me := q.waiting[id]
		for i, a := range areas {
			if !q.free(a) || q.owed(me, a) {
				continue
			}
			if len(q.writers) > 0 && !q.began {
				q.began = true
				if e.HTTP != nil {
					q.shared = e.HTTP.Conflicts()
				}
			}
			in = i
			delete(q.waiting, id)
			q.writers[id], q.wrote[id] = a, true
			q.tell() // one after it may have waited for its choice
			return true
		}
		return false
	}, func(q *queue) { delete(q.writers, id) })
	return in, end
}

// free reports whether a check may write in a, beside those writing now
// (mu held).
func (q *queue) free(a *Area) bool {
	for _, w := range q.writers {
		if q.alone || !a.Apart(w) {
			return false
		}
	}
	return true
}

// owed reports whether writing in a would keep out a check whose turn is
// before me's: one that may write now, or that needs its record as it was
// (mu held).
func (q *queue) owed(me turn, a *Area) bool {
	for _, t := range q.waiting {
		if t.at >= me.at {
			continue
		}
		if t.at < len(q.checks) { // Meta.Writes: before any payload
			return true
		}
		for _, b := range t.areas {
			if !a.Apart(b) && q.free(b) {
				return true
			}
		}
	}
	return false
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

// readsDone reports whether the phase's checks but id are done, write, or
// wait: to write themselves, for something other than the target, or for a check
// that does (mu held).
func (q *queue) readsDone(id string) bool {
	for r := range q.running {
		if _, waits := q.waits[r]; r != id && !waits && !q.wrote[r] {
			return false
		}
	}
	return !slices.ContainsFunc(q.left, func(c Check) bool {
		return !slices.ContainsFunc(q.deps[c.Meta().ID], func(d string) bool { return !q.done[d] })
	})
}
