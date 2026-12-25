package facts

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"sync"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
)

// Probed is a point's character-survival probe (inject.Probe), sent once
// per point and shared by the checks that use it.
type Probed struct {
	Probe    inject.Probe
	Exchange *httpx.Exchange // nil if the request failed
	// At is the survival at each reflection, by the canary's offset in
	// the body.
	At map[int]inject.Survival
	// shown says the value comes back somewhere a check can see it: the
	// response's body or headers, or the page a form's redirect leads to,
	// as the probe or, when the probe doesn't (a validator refusing its
	// characters), as letters added to the value. unknown: the requests
	// failed.
	shown, unknown bool
}

// Shown reports whether the point's value comes back anywhere a check can
// see it (see shown). A check whose finding needs its output in the
// response (a template's product, an expression's value) has nothing to
// find at a point where it doesn't. True when nothing is known.
func (r *Probed) Shown() bool { return r == nil || r.unknown || r.shown }

// Reflected reports whether the probe came back in the page.
func (r *Probed) Reflected() bool { return r != nil && len(r.At) > 0 }

// InputRemoved reports whether every reflection lost c: the application
// strips it from the input, so a payload that needs it can't reach the
// server's code (output encoding doesn't matter there: the server sees the
// input before it encodes anything). False when the probe wasn't
// reflected, or c's fate is unknown.
func (r *Probed) InputRemoved(c byte) bool {
	if !r.Reflected() {
		return false
	}
	for _, s := range r.At {
		if t := s[c]; t != inject.Removed {
			return false
		}
	}
	return true
}

// RemovesAny reports whether the input loses any of cs (InputRemoved), so
// that a payload that needs them all can't arrive.
func (r *Probed) RemovesAny(cs string) bool {
	for i := range len(cs) {
		if r.InputRemoved(cs[i]) {
			return true
		}
	}
	return false
}

// AnyAllows reports whether some reflection lets cs through in one of the
// treatments ok (Raw by default). True when the probe wasn't reflected:
// nothing is known.
func (r *Probed) AnyAllows(cs string, ok ...inject.Treatment) bool {
	if !r.Reflected() {
		return true
	}
	for _, s := range r.At {
		if s.Allows(cs, ok...) {
			return true
		}
	}
	return false
}

type probeEntry struct {
	once sync.Once
	res  *Probed
}

type probeCache struct {
	mu sync.Mutex
	m  map[string]*probeEntry
}

var probeKey = engine.NewKey[*probeCache]("inject.survival")

// Survival sends point p's character-survival probe, once per scan: later
// calls (from any check) get the same result.
func Survival(ctx context.Context, env *engine.Env, p inject.Point) *Probed {
	cache := engine.GetOrInit(env.KB, probeKey, func() *probeCache { return &probeCache{m: map[string]*probeEntry{}} })
	cache.mu.Lock()
	e := cache.m[p.Key()]
	if e == nil {
		e = &probeEntry{}
		cache.m[p.Key()] = e
	}
	cache.mu.Unlock()
	e.once.Do(func() {
		pr := inject.NewProbe()
		res := &Probed{Probe: pr, At: map[int]inject.Survival{}}
		if req, err := p.Build(ctx, pr.Payload(), inject.Replace); err == nil {
			if ex, err := env.HTTP.Do(req); err == nil {
				res.Exchange = ex
				if bytes.Contains(ex.Body, []byte(pr.Canary)) {
					for _, off := range pr.Offsets(ex.Body) {
						res.At[off] = pr.Read(ex.Body, off)
					}
				}
				res.shown = shownIn(ctx, env, ex, pr.Canary)
			} else {
				res.unknown = true
			}
		} else {
			res.unknown = true
		}
		// Not shown: perhaps the probe's characters were refused. Letters
		// added to the value, as payloads are.
		if !res.shown && !res.unknown {
			canary := inject.Token(10)
			if req, err := p.Build(ctx, canary, inject.Append); err == nil {
				if ex, err := env.HTTP.Do(req); err == nil {
					res.shown = shownIn(ctx, env, ex, canary)
				} else {
					res.unknown = true
				}
			}
		}
		e.res = res
	})
	return e.res
}

// SurvivalRefused sends point p's character-survival probe in a form the
// server refuses: one that accepts the value redirects or says so, and shows
// it only in the form it gives back (Dolibarr's new company). First with the
// other fields empty; then, for a record that must differ from the others, a
// second time with the same code or login, as some forms keep what was entered
// only past their first checks. It returns the point that shows the value;
// nil when none does.
func SurvivalRefused(ctx context.Context, env *engine.Env, p inject.Point) (inject.Point, *Probed) {
	probe := func(q inject.Point) *Probed {
		pr := inject.NewProbe()
		req, err := q.Build(ctx, pr.Payload(), inject.Replace)
		if err != nil {
			return nil
		}
		ex, err := env.HTTP.Do(req)
		if err != nil {
			return nil
		}
		res := &Probed{Probe: pr, Exchange: ex, At: map[int]inject.Survival{}}
		for _, off := range pr.Offsets(ex.Body) {
			res.At[off] = pr.Read(ex.Body, off)
		}
		return res
	}
	// Shown somewhere other than in links, encoded.
	shows := func(res *Probed) bool {
		for _, sv := range res.At {
			if sv['<'] != inject.URLEncoded {
				return true
			}
		}
		return false
	}
	var link *Probed
	var linked inject.Point
	if q, ok := p.Incomplete(); ok {
		if res := probe(q); res != nil && res.Reflected() {
			if shows(res) {
				return q, res
			}
			link, linked = res, q
		}
	}
	if q := p; len(q.Generated) > 0 && !slices.Contains(q.Generated, q.Name) {
		q.Generated = nil
		if first := probe(q); first != nil && ctx.Err() == nil {
			if res := probe(q); res != nil && shows(res) {
				return q, res
			}
		}
	}
	return linked, link
}

// shownIn reports whether s is in ex's body or headers, or on the page a
// form's redirect leads to.
func shownIn(ctx context.Context, env *engine.Env, ex *httpx.Exchange, s string) bool {
	if bytes.Contains(ex.Body, []byte(s)) {
		return true
	}
	for _, vs := range ex.Response.Header {
		for _, v := range vs {
			if strings.Contains(v, s) {
				return true
			}
		}
	}
	if l := inject.Landing(ctx, env.HTTP, ex); l != nil && l != ex {
		return bytes.Contains(l.Body, []byte(s))
	}
	return false
}
