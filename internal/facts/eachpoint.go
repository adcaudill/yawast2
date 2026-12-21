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
// each with a context to send its requests with. A point whose route is
// paused for long is put off; one whose requests were answered
// ErrThrottled (the route paused while it was tested) is tried again. The
// points put off come last, each once its route answers again, within
// maxPointDefer; those it doesn't reach are noted.
func EachPoint(ctx context.Context, env *engine.Env) iter.Seq2[context.Context, inject.Point] {
	return func(yield func(context.Context, inject.Point) bool) {
		pts := InjectionPoints(env)
		var later []inject.Point
		tries := map[string]int{}
		// run yields p and reports whether to go on; a point refused on the
		// way is put off.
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
		for _, p := range pts {
			if ctx.Err() != nil {
				return
			}
			if env.HTTP != nil {
				if at, ok := env.HTTP.RouteReadyAt(p.Method, p.URL); !ok || time.Until(at) > maxShortWait {
					later = append(later, p)
					continue
				}
			}
			if !run(p) {
				return
			}
		}
		deadline := time.Now().Add(maxPointDefer)
		var untested []string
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
				untested = append(untested, p.Method+" "+p.URL.Path+" "+p.Name)
				continue
			}
			if d := time.Until(at); d > 0 {
				t := time.NewTimer(d)
				select {
				case <-ctx.Done():
					t.Stop()
					return
				case <-t.C:
				}
			}
			if !run(p) {
				return
			}
		}
		if len(untested) > 0 {
			slices.Sort(untested)
			untested = slices.Compact(untested)
			env.Note(fmt.Sprintf("%d points weren't tested: their routes refused requests as too many, and didn't answer "+
				"again in time: %s", len(untested), strings.Join(untested[:min(len(untested), 8)], ", ")))
		}
	}
}

// maxShortWait is the longest pause a point is sent into, rather than put
// off.
const maxShortWait = 3 * time.Second
