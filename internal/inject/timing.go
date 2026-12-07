package inject

import (
	"context"
	"time"
)

// DelayFunc sends a request whose payload asks the target to wait for
// seconds (0 for a same-shape control) and returns the response time.
type DelayFunc func(ctx context.Context, seconds int) (time.Duration, error)

// DelayResult describes a confirmed time-based detection.
type DelayResult struct {
	Seconds  int             // the delay requested by the first probe
	Observed []time.Duration // probe and control timings, in order sent
}

// ConfirmDelay decides whether response time follows the requested delay.
//
// A single probe of d seconds must take at least ~d; only then is the
// expensive confirmation run: a zero-delay control, a 2d probe, and another
// control. Each probe must exceed the preceding control by most of its
// requested delay, and controls must be fast. A slow or overloaded target
// therefore fails confirmation rather than producing a false positive.
// Non-vulnerable inputs cost one request.
func ConfirmDelay(ctx context.Context, d time.Duration, send DelayFunc) (*DelayResult, bool, error) {
	secs := int(d.Round(time.Second) / time.Second)
	if secs < 1 {
		secs = 1
	}
	want := func(s int) time.Duration { return time.Duration(s) * time.Second }
	res := &DelayResult{Seconds: secs}
	measure := func(s int) (time.Duration, error) {
		t, err := send(ctx, s)
		res.Observed = append(res.Observed, t)
		return t, err
	}

	t1, err := measure(secs)
	if err != nil || t1 < want(secs)*95/100 {
		return nil, false, err
	}
	c1, err := measure(0)
	if err != nil || c1 >= want(secs)/2 {
		return nil, false, err
	}
	t2, err := measure(2 * secs)
	if err != nil || t2 < want(2*secs)*95/100 || t2-c1 < want(2*secs)*8/10 {
		return nil, false, err
	}
	// The delay follows what was asked for: twice the delay takes about a
	// delay longer. A server that stalls the same whatever the number (a
	// cap, or a payload read as something else) doesn't.
	if t2-t1 < want(secs)*7/10 {
		return nil, false, nil
	}
	c2, err := measure(0)
	if err != nil || c2 >= want(secs)/2 {
		return nil, false, err
	}
	return res, true, nil
}
