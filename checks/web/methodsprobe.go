package web

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(MethodsProbe{}) }

const rulePutWritable = "http.methods.put-writable"

// readOnlyMethods are methods from yawast-ng's list that change nothing on
// the server, sent to the target to see which it accepts.
var readOnlyMethods = []string{"OPTIONS", "TRACE", "TRACK", "PROPFIND", "SEARCH", "REPORT", "DEBUG", "INDEX", "POLL",
	"BPROPFIND", "X-MS-ENUMATTS"}

// MethodsProbe finds the methods a server accepts but doesn't advertise
// (yawast-ng's check_http_methods). An invented method first: a server that
// accepts it accepts anything, and the probe stops. Then the methods that
// change nothing, at the target. PUT and DELETE, which do, are tried only on
// a new file of the check's own (a random name), which is deleted again: a
// server that stores and serves it lets anyone write files. Off by default.
type MethodsProbe struct{}

func (MethodsProbe) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.methods.probe",
		Name: "HTTP methods accepted",
		Description: "Sends an invented method, then methods that change nothing, to find those the server accepts " +
			"without advertising them, and tries PUT and DELETE on a new file of its own (off by default).",
		Phase:         engine.PhaseDiscovery,
		Intrusiveness: engine.Intrusive,
		OptIn:         true,
		Tags:          []string{"methods", "deployment"},
		Rules:         []string{rulePutWritable},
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

	// PUT and DELETE, on a file of our own.
	content := "yawast " + inject.Token(16)
	file := &url.URL{Scheme: env.Target.Scheme, Host: env.Target.Host,
		Path: facts.TargetDir(env) + "yawast-" + strings.ToLower(inject.Letters(10)) + ".txt"}
	if put := send(http.MethodPut, file.String(), content); put != nil && put.Response.StatusCode >= 200 && put.Response.StatusCode < 300 {
		accepted = append(accepted, "PUT")
		if got := send(http.MethodGet, file.String(), ""); got != nil && strings.Contains(string(got.Body), content) {
			ev := put.Evidence()
			ev.Highlight = content
			ev.Data = map[string]string{"file": file.String(), "served": "the file was then served with the content sent"}
			defer func() {
				env.Emit(finding.Finding{RuleID: rulePutWritable, Confidence: finding.ConfidenceCertain,
					Location: finding.Location{URL: file.String(), Method: http.MethodPut}, Evidence: ev})
			}()
		}
		if del := send(http.MethodDelete, file.String(), ""); del != nil && del.Response.StatusCode >= 200 && del.Response.StatusCode < 300 {
			accepted = append(accepted, "DELETE")
		} else {
			env.Note("the server accepted a PUT of a test file (" + file.String() + ") but not its deletion; it holds only a random string")
		}
	}
	if len(accepted) > 0 {
		env.Observe(finding.Observation{Kind: "http.methods", Subject: target, Items: accepted,
			Data: map[string]string{"source": "probed: methods that change nothing, and PUT and DELETE on a file of the check's own"}})
	}
	return nil
}
