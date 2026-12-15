package web

import (
	"bytes"
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Methods{}) }

const (
	ruleTrace     = "http.methods.trace"
	ruleWebDAV    = "http.methods.webdav"
	ruleAllowed   = "http.methods.risky-allowed"
	ruleArbitrary = "http.methods.arbitrary"
)

// riskyMethods are worth noting when a server advertises them.
var riskyMethods = []string{"PUT", "DELETE", "TRACE", "TRACK", "CONNECT", "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK"}

// Methods probes the target with TRACE, PROPFIND, and OPTIONS. None of these
// change server state.
type Methods struct{}

func (Methods) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.methods",
		Name: "HTTP methods",
		Description: "Detects TRACE echoing (confirmed with a marker header), WebDAV PROPFIND, and risky " +
			"methods advertised by OPTIONS.",
		Phase:         engine.PhaseDiscovery,
		Intrusiveness: engine.Safe,
		Tags:          []string{"methods", "deployment"},
		Rules:         []string{ruleTrace, ruleWebDAV, ruleAllowed, ruleArbitrary},
		Observes:      []string{"http.methods"},
	}
}

func (Methods) Run(ctx context.Context, env *engine.Env) error {
	target := env.Target.String()
	do := func(method string, hdr map[string]string, body string) *httpx.Exchange {
		var rd *strings.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		var req *http.Request
		var err error
		if rd != nil {
			req, err = http.NewRequestWithContext(ctx, method, target, rd)
		} else {
			req, err = http.NewRequestWithContext(ctx, method, target, nil)
		}
		if err != nil {
			return nil
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		ex, err := env.HTTP.Do(req)
		if err != nil {
			return nil
		}
		return ex
	}
	emit := func(rule string, ex *httpx.Exchange, highlight string, data map[string]string) {
		ev := ex.Evidence()
		ev.Highlight = highlight
		ev.Data = data
		env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: target, Method: ex.Request.Method}, Evidence: ev})
	}

	// A method that doesn't exist, answered as GET is: the server doesn't
	// restrict methods at all.
	if get := do(http.MethodGet, nil, ""); get != nil && get.Response.StatusCode < 300 {
		method := "YW" + strings.ToUpper(inject.Letters(6))
		if ex := do(method, nil, ""); ex != nil && ex.Response.StatusCode < 300 &&
			inject.NewComparer(get, get).Same(ex, get) {
			emit(ruleArbitrary, ex, ex.Request.Method+" "+target, map[string]string{"method": method,
				"status": strconv.Itoa(ex.Response.StatusCode)})
		}
	}

	// TRACE: the response must echo a header we sent.
	marker := inject.Token(12)
	if ex := do(http.MethodTrace, map[string]string{"X-Yawast-Trace": marker}, ""); ex != nil &&
		ex.Response.StatusCode == http.StatusOK && bytes.Contains(ex.Body, []byte(marker)) {
		emit(ruleTrace, ex, "X-Yawast-Trace: "+marker, nil)
	}

	// PROPFIND: a WebDAV server answers 207 Multi-Status.
	propfind := `<?xml version="1.0" encoding="utf-8"?><propfind xmlns="DAV:"><prop><resourcetype/></prop></propfind>`
	if ex := do("PROPFIND", map[string]string{"Depth": "0", "Content-Type": "application/xml"}, propfind); ex != nil &&
		ex.Response.StatusCode == http.StatusMultiStatus && bytes.Contains(bytes.ToLower(ex.Body), []byte("multistatus")) {
		emit(ruleWebDAV, ex, "207 Multi-Status", nil)
	}

	// OPTIONS: advertised methods (Allow, and IIS's Public).
	if ex := do(http.MethodOptions, nil, ""); ex != nil && ex.Response.StatusCode < 400 {
		var advertised, risky []string
		for _, h := range []string{"Allow", "Public"} {
			for _, v := range ex.Response.Header.Values(h) {
				for _, m := range strings.Split(v, ",") {
					m = strings.ToUpper(strings.TrimSpace(m))
					if m != "" && !slices.Contains(advertised, m) {
						advertised = append(advertised, m)
						if slices.Contains(riskyMethods, m) {
							risky = append(risky, m)
						}
					}
				}
			}
		}
		if len(advertised) > 0 {
			env.Observe(finding.Observation{Kind: "http.methods", Subject: ex.Request.URL.String(), Value: "advertised", Items: advertised,
				Data: map[string]string{"source": "OPTIONS"}})
		}
		if len(risky) > 0 {
			emit(ruleAllowed, ex, "Allow: "+strings.Join(advertised, ", "),
				map[string]string{"methods": strings.Join(advertised, ", "), "risky": strings.Join(risky, ", ")})
		}
	}
	return nil
}
