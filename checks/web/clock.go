package web

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const ruleClockSkew = "http.clock-skew"

// clockSamples is how many responses the clock check reads; clockSkewMin
// how far they must all be out of step to report.
const (
	clockSamples = 3
	clockSkewMin = 3 * time.Minute
)

func init() { engine.Register(Clock{}) }

// Clock compares the server's clock, by its responses' Date headers, with
// the scanning machine's. A server minutes out of step isn't synchronized
// (NTP keeps clocks within milliseconds), which breaks log correlation,
// token and certificate validity checks, and time-based one-time codes. A
// cached response's Date is its origin's, so the Age header is allowed for;
// every sample must agree.
type Clock struct{}

func (Clock) Meta() engine.Meta {
	return engine.Meta{
		ID:            "http.clock",
		Name:          "Server clock",
		Description:   "Compares the Date header of a few responses with the scanning machine's clock.",
		Phase:         engine.PhaseDiscovery,
		Intrusiveness: engine.Safe,
		Tags:          []string{"http"},
		Rules:         []string{ruleClockSkew},
	}
}

func (Clock) Run(ctx context.Context, env *engine.Env) error {
	root := (&url.URL{Scheme: env.Target.Scheme, Host: env.Target.Host, Path: "/"}).String()
	var skews []time.Duration
	var last string
	for range clockSamples {
		ex, err := env.HTTP.Get(ctx, root)
		now := time.Now()
		if err != nil || ex.Response == nil {
			return nil
		}
		date, err := http.ParseTime(ex.Response.Header.Get("Date"))
		if err != nil {
			return nil // no usable Date header
		}
		if age, err := strconv.Atoi(ex.Response.Header.Get("Age")); err == nil && age > 0 {
			date = date.Add(time.Duration(age) * time.Second) // a cache's copy: its origin's Date, plus its age
		}
		// The Date header has whole seconds, and the response took time to
		// arrive: allow for both.
		skews = append(skews, date.Sub(now)+ex.Duration/2)
		last = ex.Response.Header.Get("Date")
	}
	for _, s := range skews {
		if s.Abs() < clockSkewMin {
			return nil
		}
		if (s > 0) != (skews[0] > 0) {
			return nil // not consistent
		}
	}
	slices.Sort(skews)
	median := skews[len(skews)/2].Round(time.Second)
	dir := "ahead of"
	if median < 0 {
		dir = "behind"
	}
	env.Emit(finding.Finding{RuleID: ruleClockSkew, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: root, Method: http.MethodGet},
		Evidence: finding.Evidence{Highlight: last, Data: map[string]string{
			"skew": median.Abs().String() + " " + dir + " the scanning machine's clock", "date_header": last,
			"how": strconv.Itoa(clockSamples) + " responses' Date headers (and Age, for cached ones) compared with the " +
				"scanning machine's clock, which is assumed to be synchronized",
		}}})
	return nil
}
