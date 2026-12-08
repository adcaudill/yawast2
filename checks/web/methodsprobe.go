package web

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(MethodsProbe{}) }

// rulePutWritable is http.put's.
const rulePutWritable = "http.methods.put-writable"

// readOnlyMethods are methods from yawast-ng's list that change nothing on
// the server, sent to the target to see which it accepts.
var readOnlyMethods = []string{"OPTIONS", "TRACE", "TRACK", "PROPFIND", "SEARCH", "REPORT", "DEBUG", "INDEX", "POLL",
	"BPROPFIND", "X-MS-ENUMATTS"}

// MethodsProbe finds the methods a server accepts but doesn't advertise
// (yawast-ng's check_http_methods). An invented method first: a server that
// accepts it accepts anything, and the probe stops. Then the methods that
// change nothing, at the target. Off by default. PUT is http.put's.
type MethodsProbe struct{}

func (MethodsProbe) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.methods.probe",
		Name: "HTTP methods accepted",
		Description: "Sends an invented method, then methods that change nothing, to find those the server accepts " +
			"without advertising them (off by default).",
		Phase:         engine.PhaseDiscovery,
		Intrusiveness: engine.Intrusive,
		OptIn:         true,
		Tags:          []string{"methods", "deployment"},
		Observes:      []string{"http.methods"},
	}
}

func (MethodsProbe) Run(ctx context.Context, env *engine.Env) error {
	target := env.Target.String()
	send := func(method, u, body string) *httpx.Exchange {
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, u, rd)
		if err != nil {
			return nil
		}
		ex, err := env.HTTP.Do(req)
		if err != nil {
			return nil
		}
		return ex
	}
	invented := send("XINVALIDX", target, "")
	if invented == nil {
		return nil
	}
	if invented.Response.StatusCode < 405 {
		env.Note("the server answers an invented method (XINVALIDX) with " + strconv.Itoa(invented.Response.StatusCode) +
			", as it does real ones, so which methods it accepts can't be told; methods were not probed")
		return nil
	}
	var accepted []string
	for _, m := range readOnlyMethods {
		if err := ctx.Err(); err != nil {
			return err
		}
		if ex := send(m, target, ""); ex != nil && ex.Response.StatusCode < 405 {
			accepted = append(accepted, m)
		}
	}

	if len(accepted) > 0 {
		env.Observe(finding.Observation{Kind: "http.methods", Subject: target, Value: "accepted", Items: accepted,
			Data: map[string]string{"source": "probed: methods that change nothing"}})
	}
	return nil
}
