package facts

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
)

// refusals are the statuses of a request turned away before the code
// behind it did its work: no such record, not allowed, not valid.
var refusals = map[int]bool{http.StatusBadRequest: true, http.StatusUnauthorized: true, http.StatusForbidden: true,
	http.StatusNotFound: true, http.StatusMethodNotAllowed: true, http.StatusNotAcceptable: true, http.StatusGone: true,
	http.StatusUnsupportedMediaType: true, http.StatusUnprocessableEntity: true}

var secretField = regexp.MustCompile(`(?i)pass|pwd|secret|pin$|otp|code$`)

type refusedCache struct {
	mu sync.Mutex
	m  map[string]*refusedEntry
}

type refusedEntry struct {
	once sync.Once
	res  bool
}

var refusedKey = engine.NewKey[*refusedCache]("inject.refused")

// Refused reports whether p's address turns every request away, whatever
// p's value: the point's own value, letters, a number, and nothing at all
// get the same refusal. What's wrong is then something else in the
// request (a record that isn't there, another field, the caller's rights),
// and the value under test is seldom read. Seldom, not never: a check
// sends such a point fewer payloads, not none (see Short).
//
// So too a value the server takes only as a UUID, and says so.
//
// Never so of a sign-in (it refuses every guess, and reads each: a
// password or a code beside the value), nor of a header, a cookie, or a
// path: servers read those before they refuse anything (Rack's
// Content-Type parsing, CVE-2024-25126, on addresses that always fail).
//
// Asked once per point, by whichever check comes first.
func Refused(ctx context.Context, env *engine.Env, p inject.Point) bool {
	switch p.Location {
	case inject.LocQuery, inject.LocForm, inject.LocJSON, inject.LocMultipart, inject.LocXML:
	default:
		return false
	}
	if env.Settings.Stack == "off" || secretField.MatchString(p.Name) || len(p.Siblings(secretField.MatchString)) > 0 {
		return false
	}
	if p.Location == inject.LocMultipart {
		for k := range p.Body {
			if secretField.MatchString(k) {
				return false
			}
		}
	}
	cache := engine.GetOrInit(env.KB, refusedKey, func() *refusedCache { return &refusedCache{m: map[string]*refusedEntry{}} })
	cache.mu.Lock()
	e := cache.m[p.Key()]
	if e == nil {
		e = &refusedEntry{}
		cache.m[p.Key()] = e
	}
	cache.mu.Unlock()
	e.once.Do(func() { e.res = refused(ctx, env, p) })
	return e.res
}

func refused(ctx context.Context, env *engine.Env, p inject.Point) bool {
	letters := "yw" + strings.ToLower(inject.Letters(8))
	if uuid.MatchString(p.Value) && onlyUUIDs(ctx, env, p, letters) {
		return true
	}
	var first *httpx.Exchange
	for _, v := range []string{p.Value, letters, "1", ""} {
		req, err := p.Build(ctx, v, inject.Replace)
		if err != nil {
			return false
		}
		ex, err := env.HTTP.Do(req)
		if err != nil || !refusals[ex.Response.StatusCode] {
			return false
		}
		if first == nil {
			first = ex
			continue
		}
		if ex.Response.StatusCode != first.Response.StatusCode || !alike(first, ex, p.Value, v) {
			return false
		}
	}
	return true
}

var (
	uuid      = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	wantsUUID = regexp.MustCompile(`(?i)\b[ug]uid(?:\b|_)`)
)

// onlyUUIDs reports whether the server parses p's value as a UUID, and says
// so of anything else: no payload is one, though p's own value is accepted.
// An answer that there's no such record isn't that: the value was looked up.
func onlyUUIDs(ctx context.Context, env *engine.Env, p inject.Point, letters string) bool {
	for _, v := range []string{letters, "1", p.Value + "'"} {
		req, err := p.Build(ctx, v, inject.Replace)
		if err != nil {
			return false
		}
		ex, err := env.HTTP.Do(req)
		if err != nil || ex.Response.StatusCode != http.StatusBadRequest && ex.Response.StatusCode != http.StatusUnprocessableEntity ||
			!wantsUUID.Match(ex.Body) {
			return false
		}
	}
	return true
}

// alike reports whether two refusals say the same, but for the values sent
// and what changes by itself (a time, a request's ID).
func alike(a, b *httpx.Exchange, va, vb string) bool {
	return inject.NewComparer(a, a, va, vb).Same(a, b, va, vb) || abs(len(a.Body)-len(b.Body)) <= 2*(len(va)+len(vb))+8
}

func abs(n int) int { return max(n, -n) }

// Shortened counts the points a check sent its short set of payloads, for
// its report.
type Shortened struct {
	env    *engine.Env
	mu     sync.Mutex
	routes []string
	n      int
}

// Shorten returns a counter for a check's run; call its Note at the end.
func Shorten(env *engine.Env) *Shortened { return &Shortened{env: env} }

// Is reports whether p gets the short set (Refused), and counts it.
func (s *Shortened) Is(ctx context.Context, p inject.Point) bool {
	if !Refused(ctx, s.env, p) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
	if r := p.Method + " " + p.URL.Path; !slices.Contains(s.routes, r) {
		s.routes = append(s.routes, r)
	}
	return true
}

// Note says in the report what got the short set.
func (s *Shortened) Note() {
	if s.n == 0 {
		return
	}
	slices.Sort(s.routes)
	more := ""
	if n := len(s.routes) - 8; n > 0 {
		more = fmt.Sprintf(" and %d more", n)
	}
	s.env.Note(fmt.Sprintf("%d inputs got a short set of payloads: their addresses refused the request whatever the input's value, or took only a UUID "+
		"(%s%s); --stack off sends them all", s.n, strings.Join(s.routes[:min(len(s.routes), 8)], ", "), more))
}
