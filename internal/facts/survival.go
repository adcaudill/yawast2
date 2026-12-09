package facts

import (
	"bytes"
	"context"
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
}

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
			}
		}
		e.res = res
	})
	return e.res
}
