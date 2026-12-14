package web

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/h2raw"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(H2Smuggling{}) }

// Timing for http.smuggling.h2.
var (
	h2SmuggleWait     = 12 * time.Second // how long a probe waits for an answer
	h2SmuggleSlow     = 4 * time.Second  // an answer this late (or none) is slow
	h2SmuggleFast     = 2 * time.Second  // a control must answer within this
	h2SmuggleRepeats  = 2                // more times a slow probe must be slow
	h2SmuggleFollowUp = 6                // plain requests sent after the poisoning one
)

// H2Smuggling finds HTTP/2 request smuggling by Transfer-Encoding (H2.TE):
// a front end that takes HTTP/2 and passes a request's transfer-encoding:
// chunked on to an HTTP/1.1 back end, which then ends the request where the
// chunks say, not where the HTTP/2 stream did. What's left after the chunks
// becomes the start of the next request on that back-end connection, which
// may be another visitor's.
//
// It sends transfer-encoding, which RFC 9113 forbids in HTTP/2, so it runs
// only at --level dangerous, and is meant for test systems:
//
//   - timing first (firm): a POST whose stream holds an unfinished chunked
//     body ("1\r\nA"), complete as an HTTP/2 front end reads it: a back end
//     reading the chunks waits for the rest, and the answer comes late or
//     not at all. A control with the chunked body complete must answer in
//     time; the probe must be slow h2SmuggleRepeats more times.
//   - then confirmation (certain), only after the timing shows it: a POST
//     whose chunked body ends ("0\r\n\r\n") and is followed by the start of
//     a GET of a random path, unfinished, so the back end holds it; then
//     plain GETs of the target. One answered with the random path's own
//     response (a status the target never gives) shows the back end read
//     the leftover as a request. That leftover can reach another visitor's
//     request instead of ours: hence test systems only.
type H2Smuggling struct{}

func (H2Smuggling) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.smuggling.h2",
		Name: "HTTP/2 request smuggling (H2.TE)",
		Description: "At --level dangerous, for test systems: over HTTP/2, sends transfer-encoding: chunked with an " +
			"unfinished chunked body and times the answer, then confirms by leaving the start of a request for a " +
			"random path behind a finished one and finding its response in a following request's.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Dangerous,
		After:         []string{"http.http2-headers"},
		Tags:          []string{"smuggling", "http2", "deployment"},
		Rules:         []string{ruleSmuggling},
	}
}

func (H2Smuggling) Run(ctx context.Context, env *engine.Env) error {
	t := env.Target
	if t.Scheme != "https" {
		return nil
	}
	if offered, _ := engine.Get(env.KB, http2Offered); !offered {
		return nil
	}
	path := t.EscapedPath()
	if path == "" {
		path = "/"
	}
	do := func(r h2raw.Request, wait time.Duration) (*h2raw.Response, error) {
		if err := env.HTTP.Account(ctx); err != nil {
			return nil, err
		}
		c, proto, err := env.HTTP.DialALPN(ctx, t, []string{"h2"})
		if err != nil {
			return nil, err
		}
		if proto != "h2" {
			_ = c.Close()
			return nil, errNotH2
		}
		r.Authority = t.Host
		return h2raw.Do(ctx, c, r, wait)
	}
	post := func(body string) h2raw.Request {
		return h2raw.Request{Method: "POST", Path: path, Body: []byte(body), Headers: []h2raw.Field{
			{Name: "content-type", Value: "application/x-www-form-urlencoded"},
			{Name: "transfer-encoding", Value: "chunked"}}}
	}
	// slow: no answer, or one after h2SmuggleSlow.
	slow := func(body string) (bool, time.Duration) {
		r, err := do(post(body), h2SmuggleWait)
		if err != nil {
			return errors.Is(err, os.ErrDeadlineExceeded), h2SmuggleWait
		}
		return !r.Refused() && r.Elapsed >= h2SmuggleSlow || r.Status == 504, r.Elapsed
	}
	controlFast := func() bool {
		r, err := do(post("1\r\nA\r\n0\r\n\r\n"), h2SmuggleWait)
		return err == nil && r.Elapsed < h2SmuggleFast
	}
	if !controlFast() {
		return nil // transfer-encoding refused, or the site is slow: no baseline
	}
	var times []string
	for i := 0; i <= h2SmuggleRepeats; i++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		s, d := slow("1\r\nA")
		if !s || !controlFast() {
			return nil
		}
		times = append(times, d.Round(100*time.Millisecond).String())
	}
	data := map[string]string{"technique": "H2.TE", "probe": `transfer-encoding: chunked, body "1\r\nA"`,
		"probe_times": strings.Join(times, ", ")}
	conf := finding.ConfidenceFirm

	// Confirmation: the random path's response, then a plain GET's, then
	// the poisoning request, then plain GETs looking for the random path's.
	random := "/yawast-smuggled-" + strings.ToLower(inject.Letters(10))
	direct, err1 := do(h2raw.Request{Method: "GET", Path: random, ReadBody: true}, h2SmuggleWait)
	plain, err2 := do(h2raw.Request{Method: "GET", Path: path, ReadBody: true}, h2SmuggleWait)
	if err1 == nil && err2 == nil && direct.Status != plain.Status && !direct.Refused() {
		// No Host: the following request's completes the leftover one (its
		// request line becomes the value of X-Yawast-Ignore).
		poison := "0\r\n\r\nGET " + random + " HTTP/1.1\r\nX-Yawast-Ignore: x"
		if _, err := do(post(poison), h2SmuggleWait); err == nil {
			for i := 0; i < h2SmuggleFollowUp && ctx.Err() == nil; i++ {
				r, err := do(h2raw.Request{Method: "GET", Path: path, ReadBody: true}, h2SmuggleWait)
				if err != nil || r.Status != direct.Status {
					continue
				}
				if bytes.Contains(r.Body, []byte(random)) || r.Status != plain.Status {
					conf = finding.ConfidenceCertain
					data["confirmed"] = "a GET of " + path + " (answered " + strconv.Itoa(plain.Status) + " alone) got " +
						strconv.Itoa(r.Status) + ", the answer to " + random + ", which a request before it left on the back end's connection"
					data["follow_up"] = strconv.Itoa(i + 1)
					break
				}
			}
			if conf != finding.ConfidenceCertain {
				data["confirmation"] = "the leftover request's answer didn't reach a following request of yawast's " +
					"(the front end may not reuse back-end connections, or another visitor's request got it)"
			}
		}
	}
	env.Emit(finding.Finding{RuleID: ruleSmuggling, Confidence: conf,
		Location: finding.Location{URL: t.String(), Method: "POST"}, Key: "H2.TE",
		Evidence: finding.Evidence{Payload: `transfer-encoding: chunked` + "\n" + `1\r\nA`, Data: data}})
	return nil
}
