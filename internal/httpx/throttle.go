package httpx

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

// ErrThrottled is returned for a request the target still refused as too
// many (429) after the client slowed down and asked again: a check gets no
// answer, rather than the target's "Too Many Requests" page to compare
// with its payloads' answers.
var ErrThrottled = errors.New("the target refused the request as one too many, after waiting and retrying")

var (
	// throttleRetries is how many times a request refused as too many is
	// sent again, after the pause, with the rate already as low as it
	// goes or unchanged: a refusal that lowered the rate (the client still
	// learning the target's limit, from a fast start) doesn't count.
	// maxThrottleTries bounds the tries in all.
	throttleRetries  = 4
	maxThrottleTries = 12
	// defaultPause is the wait after a refusal without a Retry-After,
	// doubled each time in a row.
	defaultPause = 2 * time.Second
	// maxPause bounds a pause, however long Retry-After asks for.
	maxPause = 2 * time.Minute
	// minRate is the slowest the client goes, in requests a second.
	minRate = 0.2
	// recoverEvery is how long the rate holds, answered and not refused,
	// before it rises again by a quarter.
	recoverEvery = 10 * time.Second
	// rateWindow is how many recent sends the rate in effect is measured
	// over, when the first refusal comes.
	rateWindow = 64
	// A path refused for slowRecovery or longer before it answers again,
	// maxSlowRecoveries times, while no other path is refused, is given
	// up on: a site's limit lets the slowed client through within moments
	// (other requests to the same path get through), a form's own limit
	// (WordPress's, one comment every 15 seconds) holds each run of
	// refusals as long as it says.
	slowRecovery      = 5 * time.Second
	maxSlowRecoveries = 3
)

// throttle slows the client to what the target accepts. A target that
// refuses requests as too many (429, or 503 with Retry-After: Rack::Attack,
// nginx's limit_req, an API gateway) answers nothing else until the scan
// slows down, and a scan that keeps going sends its payloads to that
// refusal: Password Pusher's 120 requests a minute refused 8,757 of
// 11,252. On a refusal, every request waits out the pause the target asks
// for (Retry-After, or a backoff), the rate drops to half of what it was,
// and the refused request is sent again; answers that aren't refused raise
// the rate slowly back.
type throttle struct {
	mu         sync.Mutex
	until      time.Time     // no request is sent before this
	limiter    *rate.Limiter // the rate the target accepts, once it refused one
	cap        rate.Limit    // the user's limit, if any
	pause      time.Duration // the last pause without Retry-After
	sent       []time.Time   // recent sends, for the rate in effect
	next       int
	refused    atomic.Int64 // answers refused as too many
	gaveUp     atomic.Int64 // requests still refused after the retries
	slowest    rate.Limit
	firstHit   time.Time
	lastCut    time.Time // when the rate last dropped
	lastChange time.Time // when the rate last dropped or rose
	cuts       int
	// While every refusal comes from one path (a form's own flood limit,
	// as WordPress's comment form answers 429 to comments posted too
	// quickly), only that path waits: refused paths holds each path
	// refused, and paths the pause of each while there is only one.
	// Refusals from a second path are the site's limit (above).
	refusedPaths map[string]bool
	paths        map[string]*pathLimit
	runStart     map[string]time.Time // each path's first refusal since it last answered
	slowRuns     map[string]int       // each path's runs of refusals slowRecovery or longer
	// families are path segments refused paths share, past the first
	// (BookStack's "export": /books/<slug>/export/pdf, each book's own
	// path, one route), while paths without them were answered: the route
	// waits as one path does, under the key "~"+segment. Its refusals say
	// nothing of other paths' (refusedPaths leaves them out): one refusal
	// of BookStack's API took each later export's for the site's limit,
	// and a scan of six minutes took fourteen.
	families []string
	byPath   map[string]int64 // refusals, by path key
	// global is the path whose refusal last paused every path, and what
	// that pause replaced (to put back when a probe is answered);
	// probedAt, when the last probe was sent.
	global   globalPause
	probedAt time.Time
	deferred atomic.Int64 // requests answered at once, their route paused for long
	// lately are the last paths answered, each once, the latest last: a
	// route's own answers (one export of the five a page links) don't
	// hide that the rest of the site answers.
	lately []answer
}

// recentAnswer is how lately another page must have answered for refusals
// from one route to be that route's.
const recentAnswer = 10 * time.Second

// answer is a path answered, and when.
type answer struct {
	key string
	at  time.Time
}

// maxLately bounds the paths remembered as answered lately.
const maxLately = 16

// noteAnswer records that key's path answered (mu held).
func (t *throttle) noteAnswer(key string) {
	t.lately = slices.DeleteFunc(t.lately, func(a answer) bool { return a.key == key })
	if len(t.lately) >= maxLately {
		t.lately = slices.Delete(t.lately, 0, len(t.lately)-maxLately+1)
	}
	t.lately = append(t.lately, answer{key, time.Now()})
}

// answeredLately reports whether a path that is other answered within
// recentAnswer (mu held).
func (t *throttle) answeredLately(now time.Time, other func(key string) bool) bool {
	return slices.ContainsFunc(t.lately, func(a answer) bool { return now.Sub(a.at) < recentAnswer && other(a.key) })
}

// maxRouteWait is the longest a request to a paused route waits.
var maxRouteWait = 3 * time.Second

// globalPause is a pause of every path one path's refusal began.
type globalPause struct {
	key        string
	d          time.Duration
	asked      bool          // d is the target's Retry-After
	prevPause  time.Duration // the backoff before
	prevUntil  time.Time
	prevRate   rate.Limit
	hadLimiter bool
}

// probeEvery is how often at most a refusal that would pause every path is
// checked with a probe.
const probeEvery = 30 * time.Second

// probeFor returns the page to probe with when key's refusal paused every
// path: the site's root, on req's host. "" when key's pause wasn't every
// path's, the root is key, or a probe was sent lately.
func (t *throttle) probeFor(key string, req *http.Request) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.global.key != key || time.Since(t.probedAt) < probeEvery || key == "GET /" || req.URL == nil {
		return ""
	}
	t.probedAt = time.Now()
	return (&url.URL{Scheme: req.URL.Scheme, Host: req.URL.Host, Path: "/"}).String()
}

// localize takes back the pause of every path key's refusal began, another
// path having answered (a probe): the limit is key's own, and only key
// waits. A server that limits one endpoint (Nextcloud's
// settings/api/apps/media) paused the whole scan, again and again: with
// every request held, no other path answered to tell them apart.
func (t *throttle) localize(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	g := t.global
	if g.key != key {
		return
	}
	t.global = globalPause{}
	t.until = g.prevUntil
	switch {
	case !g.hadLimiter:
		t.limiter = nil
	case t.limiter != nil:
		t.limiter.SetLimit(g.prevRate)
	}
	t.pause = g.prevPause
	t.noteAnswer("probe")
	p := t.paths[key]
	if p == nil {
		p = &pathLimit{}
		t.paths[key] = p
	}
	p.othersAnswered = true
	// The target's Retry-After stands; a backoff of the scan's own starts
	// again from the path's.
	d := g.d
	if !g.asked {
		p.pause = max(defaultPause, min(2*p.pause, maxPause))
		d = p.pause
	}
	p.pause = d
	p.until = time.Now().Add(d)
}

// familyKey is the key a family of refused paths waits under.
func familyKey(seg string) string { return "~" + seg }

// pathSegments are a key's path's segments past the first.
func pathSegments(key string) []string {
	_, path, _ := strings.Cut(key, " ")
	segs := strings.Split(strings.Trim(path, "/"), "/")
	if len(segs) < 2 {
		return nil
	}
	return segs[1:]
}

// inFamily reports whether key's path has the segment seg (past the first).
func inFamily(key, seg string) bool {
	return seg != "" && slices.Contains(pathSegments(key), seg)
}

// familyOf is the family key is in, or "" (mu held).
func (t *throttle) familyOf(key string) string {
	for _, seg := range t.families {
		if inFamily(key, seg) {
			return seg
		}
	}
	return ""
}

// commonSegment is a segment, past the first, every refused path has: the
// last such, the most specific. Words only: an id or a slug of digits
// isn't a route's.
func commonSegment(keys map[string]bool) string {
	var common []string
	first := true
	for k := range keys {
		segs := pathSegments(k)
		if first {
			common, first = slices.Clone(segs), false
			continue
		}
		common = slices.DeleteFunc(common, func(s string) bool { return !slices.Contains(segs, s) })
	}
	word := func(c string) bool {
		return len(c) >= 3 && strings.IndexFunc(c, func(r rune) bool { return r >= '0' && r <= '9' }) < 0
	}
	// A segment before the last, where there is one: the last is often a
	// format (export/pdf, export/html), shared by chance.
	last := func(c string) bool {
		for k := range keys {
			if segs := pathSegments(k); len(segs) > 0 && segs[len(segs)-1] == c {
				return true
			}
		}
		return false
	}
	for i := len(common) - 1; i >= 0; i-- {
		if c := common[i]; word(c) && !last(c) {
			return c
		}
	}
	for i := len(common) - 1; i >= 0; i-- {
		if c := common[i]; word(c) {
			return c
		}
	}
	return ""
}

// pathLimit is the pause of one path refusing requests as too many.
type pathLimit struct {
	until  time.Time
	pause  time.Duration
	gaveUp bool // still refused after the retries: its requests get no answer
	// othersAnswered: another path was answered since this one's first
	// refusal, so the limit is this path's, not the site's (a site whose
	// requests all go to one path can't tell them apart: the site's).
	othersAnswered bool
}

// pathKey is the method and path a refusal is kept under.
func pathKey(req *http.Request) string {
	if req == nil || req.URL == nil {
		return ""
	}
	return req.Method + " " + req.URL.Path
}

// onePath reports whether every refusal so far came from key's path.
func (t *throttle) onePath(key string) bool {
	return key != "" && len(t.refusedPaths) == 1 && t.refusedPaths[key]
}

// waitPath holds a request to a path refusing requests on its own until
// its pause is over; a path given up on answers ErrThrottled at once.
func (t *throttle) waitPath(ctx context.Context, key string) error {
	t.mu.Lock()
	p := t.paths[key]
	family := false
	if seg := t.familyOf(key); seg != "" && t.paths[familyKey(seg)] != nil {
		p, family = t.paths[familyKey(seg)], true
	}
	var d time.Duration
	gaveUp := false
	if p != nil {
		d, gaveUp = time.Until(p.until), p.gaveUp
	}
	t.mu.Unlock()
	// A route paused for long (BookStack's exports: a few a minute, then
	// Retry-After: 60) isn't waited on: its many paths would hold a crawl
	// that meets them one after another for a minute each.
	if family && d > maxRouteWait {
		t.deferred.Add(1)
		return ErrThrottled
	}
	if gaveUp {
		t.gaveUp.Add(1)
		return ErrThrottled
	}
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// pausedLong reports whether key's path, or its route, refusing on its
// own, is paused for longer than maxRouteWait.
func (t *throttle) pausedLong(key string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.paths[key]
	if seg := t.familyOf(key); seg != "" && t.paths[familyKey(seg)] != nil {
		p = t.paths[familyKey(seg)]
	}
	return p != nil && time.Until(p.until) > maxRouteWait
}

// givenUp reports whether key's path was given up on.
func (t *throttle) givenUp(key string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.paths[key]
	return p != nil && p.gaveUp
}

// giveUpPath marks key's path, refusing on its own, as given up on.
func (t *throttle) giveUpPath(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	// A path still refused after the retries, not once answered since its
	// first refusal, refuses on its own (a site's limit lets a slowed
	// client through again): later requests to it get no answer at once.
	if p := t.paths[key]; p != nil {
		p.gaveUp = true
	}
}

// Throttling says how the target's limit on requests slowed the scan.
type Throttling struct {
	Refused int64 // answers refused as too many (each retried)
	GaveUp  int64 // requests that got no other answer
	// Deferred counts requests answered at once because their route was
	// paused for long: their callers came back to them later (EachPoint,
	// the crawl), or noted them.
	Deferred int64
	// Routes are the paths that refused, by route (each record's export,
	// one route), with how many refusals each: the most first.
	Routes  []RouteRefusals
	Since   time.Time // the first refusal
	Slowest float64   // the lowest rate, in requests a second
	Rate    float64   // the rate at the end
}

// Throttled returns how the target's limit on requests slowed the scan, and
// whether it ever refused one.
func (c *Client) Throttled() (Throttling, bool) {
	t := &c.throttle
	if t.refused.Load() == 0 {
		return Throttling{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	out := Throttling{Refused: t.refused.Load(), GaveUp: t.gaveUp.Load(), Since: t.firstHit, Slowest: float64(t.slowest),
		Deferred: t.deferred.Load(), Routes: t.routes()}
	if t.limiter != nil {
		out.Rate = float64(t.limiter.Limit())
	}
	return out, true
}

// RouteRefusals is a route that refused requests as too many.
type RouteRefusals struct {
	Route   string // a method and path, or a route's: paths with /export/
	Refused int64
}

// routes groups the refused paths: those in the route paused as one (the
// family) under its segment. Called with t.mu held.
func (t *throttle) routes() []RouteRefusals {
	by := map[string]int64{}
	for k, n := range t.byPath {
		if seg := t.familyOf(k); seg != "" {
			k = "paths with /" + seg + "/" // any method: the route waits as one
		}
		by[k] += n
	}
	out := make([]RouteRefusals, 0, len(by))
	for k, n := range by {
		out = append(out, RouteRefusals{Route: k, Refused: n})
	}
	slices.SortFunc(out, func(a, b RouteRefusals) int {
		if a.Refused != b.Refused {
			return int(b.Refused - a.Refused)
		}
		return strings.Compare(a.Route, b.Route)
	})
	return out
}

// ThrottleNow says how the target's limit holds the scan now: the rate
// it's held to (0: none), and the routes paused on their own.
func (c *Client) ThrottleNow() (rate float64, paused []string) {
	t := &c.throttle
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.limiter != nil {
		rate = float64(t.limiter.Limit())
	}
	now := time.Now()
	for k, p := range t.paths {
		if p.gaveUp || now.Before(p.until) {
			if strings.HasPrefix(k, "~") {
				k = "paths with /" + strings.TrimPrefix(k, "~") + "/"
			}
			paused = append(paused, k)
		}
	}
	slices.Sort(paused)
	return rate, paused
}

// wait holds a request until the pause is over and the rate allows it.
func (t *throttle) wait(ctx context.Context) error {
	// The pause is checked again after the rate's wait: a pause that began
	// while a request waited its turn holds it too (requests queued for
	// the rate, released into a pause, were all refused, and each dropped
	// the rate again).
	for {
		t.mu.Lock()
		d := time.Until(t.until)
		l := t.limiter
		t.mu.Unlock()
		if d > 0 {
			timer := time.NewTimer(d)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
		if l != nil {
			if err := l.Wait(ctx); err != nil {
				return err
			}
		}
		t.mu.Lock()
		paused := time.Now().Before(t.until)
		t.mu.Unlock()
		if !paused {
			break
		}
	}
	t.mu.Lock()
	if len(t.sent) < rateWindow {
		t.sent = append(t.sent, time.Now())
	} else {
		t.sent[t.next] = time.Now()
		t.next = (t.next + 1) % rateWindow
	}
	t.mu.Unlock()
	return nil
}

// refusedAsTooMany reports whether resp refuses the request as one too
// many: a 429, or a 503 that says when to come back.
func refusedAsTooMany(resp *http.Response) bool {
	return resp.StatusCode == http.StatusTooManyRequests ||
		(resp.StatusCode == http.StatusServiceUnavailable && resp.Header.Get("Retry-After") != "")
}

// retryAfter parses a Retry-After header: seconds, or an HTTP date.
func retryAfter(v string, now time.Time) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	if n, err := strconv.Atoi(v); err == nil && n >= 0 {
		return time.Duration(n) * time.Second, true
	}
	if at, err := http.ParseTime(v); err == nil {
		return max(0, at.Sub(now)), true
	}
	return 0, false
}

// hit records a refusal of a request sent at sent: every request pauses as
// long as the target asks (or a backoff), and the rate drops to half of the
// rate in effect. A request sent before the rate last dropped was sent at
// the old rate: its refusal extends the pause, but doesn't drop the rate
// again (a burst of requests in flight, all refused, would take it to the
// floor at once).
//
// cut reports whether the rate dropped: a refusal that teaches the client
// a lower rate isn't held against the request (see throttleRetries).
func (t *throttle) hit(resp *http.Response, sent time.Time) (did string, cut bool) {
	t.refused.Add(1)
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.firstHit.IsZero() {
		t.firstHit = now
	}
	d, ok := retryAfter(resp.Header.Get("Retry-After"), now)
	key := pathKey(resp.Request)
	if t.refusedPaths == nil {
		t.refusedPaths, t.paths = map[string]bool{}, map[string]*pathLimit{}
		t.runStart, t.slowRuns = map[string]time.Time{}, map[string]int{}
	}
	seg := t.familyOf(key)
	if seg == "" {
		t.refusedPaths[key] = true
	}
	if t.byPath == nil {
		t.byPath = map[string]int64{}
	}
	t.byPath[key]++
	if t.runStart[key].IsZero() {
		t.runStart[key] = now
	}
	if t.paths[key] == nil {
		t.paths[key] = &pathLimit{}
	}
	if t.onePath(key) && t.slowRuns[key] >= maxSlowRecoveries {
		t.paths[key].gaveUp = true
		return "gave up on " + key + " (it alone refused, each time for " + slowRecovery.String() + " or more)", false
	}
	// Another page answered just now: the refusal is taken as this path's
	// own (a site's limit soon refuses another path too, and then holds
	// every request).
	recentOther := t.answeredLately(now, func(k string) bool { return k != key })
	if p := t.paths[key]; t.onePath(key) && (p.othersAnswered || recentOther) {
		// Only this path refuses, while others are answered: it waits,
		// the rest of the scan doesn't.
		if !ok {
			p.pause = max(defaultPause, min(2*p.pause, maxPause))
			d = p.pause
		}
		d = min(max(d, 500*time.Millisecond), maxPause)
		p.until = now.Add(d)
		return "pause " + d.Round(100*time.Millisecond).String() + " for " + key + " (only it refused)", false
	}
	// Several paths refusing, all with one segment (each book's export),
	// while others answer: that route's limit, not the site's.
	if seg != "" || len(t.refusedPaths) > 1 {
		// Another page answered lately, before the first refusal too: the
		// first refusal holds every request, and a crawl meets a record's
		// exports one after another (each a refusal), so no other answer
		// comes after it. A site's limit refuses other paths as well, and
		// those share no segment: the site's pause again. A route known to
		// have its own limit needs no such answer.
		known := seg != ""
		if !known {
			seg = commonSegment(t.refusedPaths)
		}
		if known || (seg != "" && t.answeredLately(now, func(k string) bool { return !inFamily(k, seg) })) {
			if !known {
				t.families = append(t.families, seg)
				clear(t.refusedPaths) // all the route's
			}
			fk := familyKey(seg)
			fp := t.paths[fk]
			if fp == nil {
				fp = &pathLimit{othersAnswered: true}
				t.paths[fk] = fp
			}
			if !ok {
				fp.pause = max(defaultPause, min(2*fp.pause, maxPause))
				d = fp.pause
			}
			d = min(max(d, 500*time.Millisecond), maxPause)
			fp.until = now.Add(d)
			return "pause " + d.Round(100*time.Millisecond).String() + " for paths with /" + seg + "/ (only they refused)", false
		}
	}
	if len(t.refusedPaths) > 1 {
		// The site's limit: the pause below holds every path (a path
		// already given up on stays so).
		for k, p := range t.paths {
			if strings.HasPrefix(k, "~") {
				continue // a route's own limit stands beside the site's
			}
			p.until, p.pause, p.othersAnswered = time.Time{}, 0, false
			if !p.gaveUp && k != key {
				delete(t.paths, k)
			}
		}
	}
	g := globalPause{key: key, prevUntil: t.until, hadLimiter: t.limiter != nil, asked: ok, prevPause: t.pause}
	if t.limiter != nil {
		g.prevRate = t.limiter.Limit()
	}
	if !ok {
		if t.pause == 0 {
			t.pause = defaultPause
		} else {
			t.pause = min(2*t.pause, maxPause)
		}
		d = t.pause
	}
	d = min(max(d, 500*time.Millisecond), maxPause)
	g.d = d
	t.global = g
	if until := now.Add(d); until.After(t.until) {
		t.until = until
	}
	did = "pause " + time.Until(t.until).Round(100*time.Millisecond).String()
	if !t.lastCut.IsZero() && sent.Before(t.lastCut) {
		return did + "; sent before the last cut, rate kept", false
	}
	// The rate rises again only after it held recoverEvery past the pause.
	t.lastCut, t.lastChange = now, t.until
	t.cuts++
	var r, was rate.Limit
	if t.limiter != nil {
		was = t.limiter.Limit()
		r = was / 2
	} else {
		was = rate.Inf
		r = t.observedRate(now) / 2
	}
	r = max(r, rate.Limit(minRate))
	cut = r < was
	if t.limiter == nil {
		t.limiter = rate.NewLimiter(r, 1)
	} else {
		t.limiter.SetLimit(r)
	}
	if t.slowest == 0 || r < t.slowest {
		t.slowest = r
	}
	return did + "; rate " + strconv.FormatFloat(float64(r), 'f', 2, 64) + "/s", cut
}

// observedRate is the rate of the recent sends, in requests a second.
func (t *throttle) observedRate(now time.Time) rate.Limit {
	if len(t.sent) < 2 {
		return rate.Limit(1)
	}
	oldest := now
	for _, s := range t.sent {
		if s.Before(oldest) {
			oldest = s
		}
	}
	span := now.Sub(oldest).Seconds()
	if span <= 0 {
		return rate.Limit(len(t.sent))
	}
	return rate.Limit(float64(len(t.sent)) / span)
}

// answered records an answer not refused: a run of them raises the rate
// by a quarter, up to the user's limit.
func (t *throttle) answered(key string) {
	if t.refused.Load() == 0 {
		t.mu.Lock()
		t.noteAnswer(key)
		t.mu.Unlock()
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pause = 0 // the backoff doubles only over refusals in a row
	t.noteAnswer(key)
	if seg := t.familyOf(key); seg != "" {
		delete(t.paths, familyKey(seg)) // the route answers again
	}
	if start := t.runStart[key]; !start.IsZero() {
		if time.Since(start) >= slowRecovery {
			t.slowRuns[key]++
		}
		delete(t.runStart, key)
	}
	if p := t.paths[key]; p != nil && !p.gaveUp {
		delete(t.paths, key) // the path answers: not refusing on its own
	}
	for k, p := range t.paths {
		if k != key {
			p.othersAnswered = true
		}
	}
	if t.limiter == nil || time.Since(t.lastChange) < recoverEvery {
		return
	}
	t.lastChange = time.Now()
	r := t.limiter.Limit() * 1.25
	if t.cap > 0 {
		r = min(r, t.cap)
	}
	t.limiter.SetLimit(r)
	t.pause = 0
}
