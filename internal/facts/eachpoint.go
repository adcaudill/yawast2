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
// a time, so its new records don't show in the pages another is comparing;
// checks write side by side where their writes are known not to meet
// (WriteAreas, BeginWritesIn).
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
					"again in time: %s", len(untested), strings.Join(untested[:min(len(untested), 8)], ", ")))
			}
		}()
		if !eachPass(ctx, env, reads, env.BeginReads, yield, &untested) {
			return
		}
		if !env.Allows(engine.Intrusive) { // the check won't send any
			eachPass(ctx, env, writes, func(context.Context) func() { return func() {} }, yield, &untested)
			return
		}
		areas, groups := byArea(env, writes)
		for len(groups) > 0 {
			i, end := env.BeginWritesIn(ctx, areas...)
			area, pts := areas[i], groups[i]
			areas, groups = slices.Delete(areas, i, i+1), slices.Delete(groups, i, i+1)
			held := true
			begin := func(ctx context.Context) func() {
				if held { // the pass this group waited for
					held = false
					return end
				}
				_, again := env.BeginWritesIn(ctx, area)
				return again
			}
			if !eachPass(ctx, env, pts, begin, yield, &untested) {
				return
			}
		}
	}
}

// WriteAreas says which part of the site a point's requests write to, or
// nil where that isn't known (storing's map, once it's made).
var WriteAreas = engine.NewKey[func(inject.Point) *engine.Area]("facts.write-areas")

// byArea groups points by the area they write to, each in order, those
// that may write anywhere last.
func byArea(env *engine.Env, pts []inject.Point) (areas []*engine.Area, groups [][]inject.Point) {
	of, _ := engine.Get(env.KB, WriteAreas)
	var anywhere []inject.Point
	for _, p := range pts {
		var a *engine.Area
		if of != nil {
			a = of(p)
		}
		if a == nil {
			anywhere = append(anywhere, p)
			continue
		}
		i := slices.Index(areas, a)
		if i < 0 {
			i, areas, groups = len(areas), append(areas, a), append(groups, nil)
		}
		groups[i] = append(groups[i], p)
	}
	if len(anywhere) > 0 {
		areas, groups = append(areas, nil), append(groups, anywhere)
	}
	return areas, groups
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
