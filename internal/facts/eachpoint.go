package facts

import (
	"context"
	"fmt"
	"iter"
	"slices"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/idle"
	"github.com/adcaudill/yawast2/internal/inject"
)

// Points on a route the target refuses as too many, paused for long
// (BookStack's exports, a few a minute), aren't tested while it's paused,
// nor left untested: they come again once the route answers.
const (
	// maxPointDefer is how long a check waits, after its other points,
	// for the routes of the points it put off.
	maxPointDefer = 2 * time.Minute
	// maxPointTries is how many times a point is tried.
	maxPointTries = 3
)

// EachPoint yields the points the injection checks test (InjectionPoints),
// each with a context to send its requests with.
//
// The points that only read come first, while other checks read and
// compare pages too (BeginReads); the points that write (a form that
// stores or creates) come once every check has done that, one check's at
// a time (BeginWrites), so its new records don't show in the pages another
// is comparing.
//
// A point whose route is paused for long is put off; one whose requests
// were answered ErrThrottled (the route paused while it was tested) is
// tried again. The points put off come at the end of their pass, each once
// its route answers again, within maxPointDefer, other checks going on
// meanwhile; those it doesn't reach are noted.
func EachPoint(ctx context.Context, env *engine.Env) iter.Seq2[context.Context, inject.Point] {
	return func(yield func(context.Context, inject.Point) bool) {
		var reads, writes []inject.Point
		for _, p := range InjectionPoints(env) {
			if p.Idempotent() {
				reads = append(reads, p)
			} else {
				writes = append(writes, p)
			}
		}
		var untested []string
		defer func() {
			if len(untested) > 0 {
				slices.Sort(untested)
				untested = slices.Compact(untested)
				env.Note(fmt.Sprintf("%d points weren't tested: their routes refused requests as too many, and didn't answer "+
					"again in time, or took too long to answer: %s", len(untested), strings.Join(untested[:min(len(untested), 8)], ", ")))
			}
		}()
		if !eachPass(ctx, env, reads, env.BeginReads, yield, &untested) {
			return
		}
		begin := env.BeginWrites
		if !env.Allows(engine.Intrusive) { // the check won't send any
			begin = func(context.Context) func() { return func() {} }
		}
		eachPass(ctx, env, writes, begin, yield, &untested)
	}
}

// eachPass yields pts between begin and the function it returns, then
// those on routes paused for long, each in a pass of its own once its
// route answers. It reports whether to go on.
func eachPass(ctx context.Context, env *engine.Env, pts []inject.Point, begin func(context.Context) func(),
	yield func(context.Context, inject.Point) bool, untested *[]string) bool {
	if len(pts) == 0 {
		return ctx.Err() == nil
	}
	var later []inject.Point
	tries := map[string]int{}
	run := func(p inject.Point) bool {
		tries[p.Key()]++
		pctx, n := httpx.WithThrottledCount(ctx)
		if env.HTTP != nil { // an edit form's record is put back after the point's tests
			var putBack func()
			pctx, putBack = env.HTTP.DeferRestore(pctx)
			defer putBack()
		}
		if !yield(pctx, p) {
			return false
		}
		if n.Load() > 0 && tries[p.Key()] < maxPointTries {
			later = append(later, p)
		}
		return true
	}
	goOn := func() bool {
		defer begin(ctx)()
		for _, p := range pts {
			if ctx.Err() != nil {
				return false
			}
			if env.HTTP != nil {
				if at, ok := env.HTTP.RouteReadyAt(p.Method, p.URL); !ok || time.Until(at) > maxShortWait {
					later = append(later, p)
					continue
				}
			}
			if !run(p) {
				return false
			}
		}
		return true
	}()
	if !goOn {
		return false
	}
	deadline := time.Now().Add(maxPointDefer)
	for len(later) > 0 && ctx.Err() == nil {
		// The route that answers first, first.
		ready := func(p inject.Point) (time.Time, bool) { return env.HTTP.RouteReadyAt(p.Method, p.URL) }
		slices.SortStableFunc(later, func(a, b inject.Point) int {
			ta, _ := ready(a)
			tb, _ := ready(b)
			return ta.Compare(tb)
		})
		p := later[0]
		later = later[1:]
		at, ok := ready(p)
		if !ok || at.After(deadline) {
			*untested = append(*untested, p.Method+" "+p.URL.Path+" "+p.Name)
			continue
		}
		if d := time.Until(at); d > 0 {
			if idle.Sleep(ctx, d, "a route that refused requests as too many") != nil {
				return false
			}
		}
		if !func() bool { defer begin(ctx)(); return run(p) }() {
			return false
		}
	}
	return ctx.Err() == nil
}

// maxShortWait is the longest pause a point is sent into, rather than put
// off.
const maxShortWait = 3 * time.Second
