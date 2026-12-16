package web

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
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
	h2SmuggleFollowUp = 6                // plain requests sent after the poisoning one, then as many at once
	h2SmugglePause    = time.Second      // before them, for the front end to pool the back-end connection
)

// H2Smuggling finds HTTP/2 request smuggling: a front end that takes
// HTTP/2 and passes requests on to an HTTP/1.1 back end, framed by a header
// the back end trusts and the front end didn't check. The back end then ends
// the request where that header says, not where the HTTP/2 stream did, and
// what's left becomes the start of the next request on that back-end
// connection, which may be another visitor's. Two techniques:
//
//   - H2.TE: transfer-encoding: chunked passed on, so the back end reads
//     chunks.
//   - H2.CL: content-length passed on unchecked against the DATA the
//     stream carried (Varnish before 6.6.1, VSV00007), so the back end
//     reads that many bytes.
//
// Both send what RFC 9113 calls malformed (transfer-encoding at all, or a
// content-length the DATA doesn't match), so it runs only at --level
// dangerous, and is meant for test systems. For each technique:
//
//   - timing first (firm): a POST whose stream is complete as an HTTP/2
//     front end reads it, but not as the back end would (an unfinished
//     chunked body, "1\r\nA"; or one byte, "A", with content-length: 5): a
//     back end reading by the header waits for the rest, and the answer
//     comes late or not at all. A control framed correctly must answer in
//     time; the probe must be slow h2SmuggleRepeats more times.
//   - then confirmation (certain), only after the timing shows it: a POST
//     whose framing, by the header, ends early ("0\r\n\r\n" ends the
//     chunks; content-length: 1 covers only "A"), followed by the start of
//     a GET of a random path, unfinished, so the back end holds it; then
//     plain GETs of the target, each with a query of its own so no cache
//     answers them. One answered with the random path's own response (a
//     status the target never gives) shows the back end read the leftover
//     as a request. That leftover can reach another visitor's request
//     instead of ours: hence test systems only.
type H2Smuggling struct{}

// h2Technique is one way of framing a request body that an HTTP/2 front
// end and an HTTP/1.1 back end might read differently.
type h2Technique struct {
	name    string
	header  func(body string, declared int) h2raw.Field // the framing header for a body
	control string                                      // framed correctly
	slow    string                                      // complete for HTTP/2, unfinished by the header
	slowLen int                                         // content-length declared for slow (H2.CL)
	ends    string                                      // ends the body by the header, before the leftover
	probe   string                                      // the slow probe, for the evidence
}

var h2Techniques = []h2Technique{
	{name: "H2.TE",
		header:  func(string, int) h2raw.Field { return h2raw.Field{Name: "transfer-encoding", Value: "chunked"} },
		control: "1\r\nA\r\n0\r\n\r\n", slow: "1\r\nA", ends: "0\r\n\r\n",
		probe: `transfer-encoding: chunked, body "1\r\nA"`},
	{name: "H2.CL",
		header: func(body string, declared int) h2raw.Field {
			if declared == 0 {
				declared = len(body)
			}
			return h2raw.Field{Name: "content-length", Value: strconv.Itoa(declared)}
		},
		control: "A", slow: "A", slowLen: 5, ends: "A",
		probe: `content-length: 5, body "A" (one byte)`},
}

func (H2Smuggling) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.smuggling.h2",
		Name: "HTTP/2 request smuggling (H2.TE, H2.CL)",
		Description: "At --level dangerous, for test systems: over HTTP/2, sends transfer-encoding: chunked with an " +
			"unfinished chunked body, and a content-length longer than the body, and times the answers; then confirms " +
			"by leaving the start of a request for a random path behind a finished one and finding its response in a " +
			"following request's.",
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
	// get fetches the target with a query of its own, past any cache.
	get := func() (*h2raw.Response, error) {
		return do(h2raw.Request{Method: "GET", Path: path + "?yawast=" + strings.ToLower(inject.Letters(8)), ReadBody: true}, h2SmuggleWait)
	}
	for _, tech := range h2Techniques {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		smuggleH2(ctx, env, tech, path, do, get)
	}
	return nil
}

// smuggleH2 tries one technique, and reports what it finds.
func smuggleH2(ctx context.Context, env *engine.Env, tech h2Technique, path string,
	do func(h2raw.Request, time.Duration) (*h2raw.Response, error), get func() (*h2raw.Response, error)) {
	post := func(body string, declared int) h2raw.Request {
		return h2raw.Request{Method: "POST", Path: path, Body: []byte(body), Headers: []h2raw.Field{
			{Name: "content-type", Value: "application/x-www-form-urlencoded"}, tech.header(body, declared)}}
	}
	// slow: no answer, or one after h2SmuggleSlow.
	slow := func() (bool, time.Duration) {
		r, err := do(post(tech.slow, tech.slowLen), h2SmuggleWait)
		if err != nil {
			return errors.Is(err, os.ErrDeadlineExceeded), h2SmuggleWait
		}
		return !r.Refused() && r.Elapsed >= h2SmuggleSlow || r.Status == 504, r.Elapsed
	}
	controlFast := func() bool {
		r, err := do(post(tech.control, 0), h2SmuggleWait)
		return err == nil && !r.Refused() && r.Elapsed < h2SmuggleFast
	}
	if !controlFast() {
		return // the header refused, or the site is slow: no baseline
	}
	var times []string
	for i := 0; i <= h2SmuggleRepeats; i++ {
		if ctx.Err() != nil {
			return
		}
		s, d := slow()
		if !s || !controlFast() {
			return
		}
		times = append(times, d.Round(100*time.Millisecond).String())
	}
	data := map[string]string{"technique": tech.name, "probe": tech.probe, "probe_times": strings.Join(times, ", ")}
	conf := finding.ConfidenceFirm

	// Confirmation: the random path's response, then a plain GET's, then
	// the poisoning request, then plain GETs looking for the random path's.
	random := "/yawast-smuggled-" + strings.ToLower(inject.Letters(10))
	direct, err1 := do(h2raw.Request{Method: "GET", Path: random, ReadBody: true}, h2SmuggleWait)
	plain, err2 := get()
	if err1 == nil && err2 == nil && direct.Status != plain.Status && !direct.Refused() {
		// No Host: the following request's completes the leftover one (its
		// request line becomes the value of X-Yawast-Ignore).
		ends := tech.ends
		poison := ends + "GET " + random + " HTTP/1.1\r\nX-Yawast-Ignore: x"
		declared := 0
		if tech.name == "H2.CL" {
			declared = len(ends)
		}
		if _, err := do(post(poison, declared), h2SmuggleWait); err == nil {
			// The leftover's answer: the random path's status (and its
			// name, if the page gives it), where the target gives another.
			smuggled := func(r *h2raw.Response) bool {
				return r != nil && r.Status == direct.Status && (bytes.Contains(r.Body, []byte(random)) || r.Status != plain.Status)
			}
			confirm := func(r *h2raw.Response, n int) {
				conf = finding.ConfidenceCertain
				data["confirmed"] = "a GET of " + path + " (answered " + strconv.Itoa(plain.Status) + " alone) got " +
					strconv.Itoa(r.Status) + ", the answer to " + random + ", which a request before it left on the back end's connection"
				data["follow_up"] = strconv.Itoa(n)
			}
			// One at a time first, then all at once: a front end with a
			// pool of back-end connections may hand ours out only when
			// the ones used since are busy.
			select {
			case <-ctx.Done():
			case <-time.After(h2SmugglePause):
			}
			for i := 0; i < h2SmuggleFollowUp && ctx.Err() == nil && conf != finding.ConfidenceCertain; i++ {
				if r, err := get(); err == nil && smuggled(r) {
					confirm(r, i+1)
				}
			}
			if conf != finding.ConfidenceCertain && ctx.Err() == nil {
				answers := make([]*h2raw.Response, h2SmuggleFollowUp)
				var wg sync.WaitGroup
				for i := range answers {
					wg.Add(1)
					go func() {
						defer wg.Done()
						answers[i], _ = get()
					}()
				}
				wg.Wait()
				for i, r := range answers {
					if smuggled(r) {
						confirm(r, h2SmuggleFollowUp+i+1)
						break
					}
				}
			}
			if conf != finding.ConfidenceCertain {
				data["confirmation"] = "the leftover request's answer didn't reach a following request of yawast's " +
					"(the front end may not reuse back-end connections, or another visitor's request got it)"
			}
		}
	}
	payload := tech.header(tech.slow, tech.slowLen)
	env.Emit(finding.Finding{RuleID: ruleSmuggling, Confidence: conf,
		Location: finding.Location{URL: env.Target.String(), Method: "POST"}, Key: tech.name,
		Evidence: finding.Evidence{Payload: payload.Name + ": " + payload.Value + "\n" + strconv.Quote(tech.slow), Data: data}})
}
