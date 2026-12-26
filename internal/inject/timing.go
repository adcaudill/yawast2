package inject

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/adcaudill/yawast2/internal/httpx"
)

// DelayFunc sends a request whose payload asks the target to wait for
// seconds (0 for a same-shape control) and returns the response time.
type DelayFunc func(ctx context.Context, seconds int) (time.Duration, error)

// delayMu serializes delay confirmations (see ConfirmDelay).
var delayMu sync.Mutex

type timingKey struct{}

// Quietly returns ctx to time the target with, when no other confirmation
// runs, and the tests beside this one wait (httpx.Quiet), until the function
// it returns is called. Confirmations made with that context belong to it.
func Quietly(ctx context.Context) (context.Context, func()) {
	if ctx.Value(timingKey{}) != nil {
		return ctx, func() {}
	}
	delayMu.Lock()
	ctx, others := httpx.Quiet(ctx)
	return context.WithValue(ctx, timingKey{}, true), func() {
		others()
		delayMu.Unlock()
	}
}

// DelayResult describes a confirmed time-based detection.
type DelayResult struct {
	Seconds  int             // the delay requested by the first probe
	Observed []time.Duration // probe and control timings, in order sent
	// Multiple is how many times each sleep ran (1, or more for a payload
	// that reached several queries of the request, or a sleep run per row).
	Multiple int
}

// ConfirmDelay decides whether response time follows the requested delay.
//
// A single probe of d seconds must take at least ~d; only then is the
// expensive confirmation run: a zero-delay control, a 2d probe, another
// control, the d probe again, and a third control. Each probe must exceed the controls by most of its requested
// delay, twice the delay must take about a delay longer, and the two
// controls must agree. The delay is measured over the controls, not from
// zero: an endpoint that is slow by its own work (DVWA's API pings a host
// for three seconds before answering) still shows the delay on top. A
// target whose timing wanders fails confirmation rather than producing a
// false positive. Non-vulnerable inputs cost one request.
//
// A probe that takes a whole multiple of the delay (the payload reached
// several queries, each sleeping) is measured again asking for less, so
// the 2d probe stays within the request timeout, and every timing is then
// held to that multiple.
//
// Confirmations run one at a time, whatever check asks: a server that
// handles a session's requests one after another (PHP's session lock)
// makes a request wait while another check's probe sleeps, and the two
// probes' timings would match.
func ConfirmDelay(ctx context.Context, d time.Duration, send DelayFunc) (*DelayResult, bool, error) {
	if ctx.Value(timingKey{}) == nil {
		delayMu.Lock()
		defer delayMu.Unlock()
	}
	secs := int(d.Round(time.Second) / time.Second)
	if secs < 1 {
		secs = 1
	}
	mult := 1
	want := func(s int) time.Duration { return time.Duration(s*mult) * time.Second }
	res := &DelayResult{Seconds: secs, Multiple: 1}
	measure := func(s int) (time.Duration, error) {
		t, err := send(ctx, s)
		res.Observed = append(res.Observed, t)
		return t, err
	}

	t1, err := measure(secs)
	if err != nil || t1 < want(secs)*95/100 {
		return nil, false, err
	}
	// It took that long: from here on, with the tests beside this one held.
	// (Not for the first probe, which nearly every input gets.)
	ctx, others := httpx.Quiet(ctx)
	defer others()
	// Far longer than asked for: over a control (the endpoint may be slow
	// by its own work), the sleep may have run several times. Then ask
	// for less (the total within what was asked for at first), and hold
	// the timings to that multiple.
	if t1 >= want(secs)*7/4 {
		c0, err := measure(0)
		if err != nil {
			return nil, false, err
		}
		if k := int((t1 - c0 + want(secs)/4) / want(secs)); k >= 2 {
			mult, secs = k, max(1, secs/k)
			res.Seconds, res.Multiple = secs, k
			if t1, err = measure(secs); err != nil || t1 < want(secs)*95/100 {
				return nil, false, err
			}
		}
	}
	c1, err := measure(0)
	if err != nil || t1-c1 < want(secs)*8/10 {
		return nil, false, err
	}
	t2, err := measure(2 * secs)
	if err != nil || t2-c1 < want(2*secs)*8/10 {
		return nil, false, err
	}
	// The delay follows what was asked for: twice the delay takes about a
	// delay longer. A server that stalls the same whatever the number (a
	// cap, or a payload read as something else) doesn't.
	if t2-t1 < want(secs)*7/10 {
		return nil, false, nil
	}
	c2, err := measure(0)
	if err != nil || t2-c2 < want(2*secs)*8/10 {
		return nil, false, err
	}
	// The controls agree: the endpoint's own time is steady, so what the
	// probes add over it is the delay.
	if diff := c2 - c1; diff > want(secs)/3 || -diff > want(secs)/3 {
		return nil, false, nil
	}
	// Again: the first delay, then a control. A sleep takes the same time
	// twice; an endpoint that is slow at random (WordPress's update check,
	// which waits on wordpress.org) matched the four timings above by
	// chance once, and doesn't match them again.
	t3, err := measure(secs)
	if err != nil || t3-c1 < want(secs)*8/10 {
		return nil, false, err
	}
	if diff := t3 - t1; diff > want(secs)/3 || -diff > want(secs)/3 {
		return nil, false, nil
	}
	c3, err := measure(0)
	if err != nil {
		return nil, false, err
	}
	if diff := c3 - c1; diff > want(secs)/3 || -diff > want(secs)/3 {
		return nil, false, nil
	}
	return res, true, nil
}

// ConfirmWork is ConfirmDelay for payloads that keep the server busy rather
// than sleep (a query that counts, where the database has no sleep function).
// How long they take isn't what was asked for: it depends on the server's load
// and, on Oracle, grows faster than the count. So the timings are compared
// with one another, not with a number of seconds: over two rounds of the
// work, a control, twice the work, and a control, every control must be
// quick and steady, each answer to the work slower than every control by most
// of a second, and each to twice the work slower than every one to the work.
// An endpoint slow at random would have to fall into that order eight times.
func ConfirmWork(ctx context.Context, send DelayFunc) (*DelayResult, bool, error) {
	ctx, done := Quietly(ctx)
	defer done()
	res := &DelayResult{Seconds: 1, Multiple: 1}
	var controls, single, double []time.Duration
	measure := func(s int) (time.Duration, error) {
		t, err := send(ctx, s)
		res.Observed = append(res.Observed, t)
		return t, err
	}
	for _, s := range []int{1, 0, 2, 0, 1, 0, 2, 0} {
		t, err := measure(s)
		if err != nil {
			return nil, false, err
		}
		switch s {
		case 0:
			controls = append(controls, t)
		case 1:
			single = append(single, t)
		default:
			double = append(double, t)
		}
		if !worked(controls, single, double) {
			return nil, false, nil
		}
	}
	return res, true, nil
}

const (
	workGain   = 600 * time.Millisecond // the work's time over any control
	workSpread = 300 * time.Millisecond // between the controls
)

// worked reports whether the timings so far are ordered as ConfirmWork asks.
func worked(controls, single, double []time.Duration) bool {
	if slices.Min(single) < workGain {
		return false
	}
	if len(controls) == 0 {
		return true
	}
	slowest := slices.Max(controls)
	if slowest-slices.Min(controls) > workSpread || slices.Min(single)-slowest < workGain {
		return false
	}
	// Twice the work: half as much again over the control, at least.
	return len(double) == 0 || 2*(slices.Min(double)-slowest) >= 3*(slices.Max(single)-slowest)
}
