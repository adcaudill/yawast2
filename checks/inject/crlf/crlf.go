// Package crlf detects CRLF injection into response headers (HTTP response
// splitting).
package crlf

import (
	"context"
	"net/http"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Check{}) }

const (
	rule              = "inject.crlf"
	ruleCookieAttr    = "inject.cookie.attribute"
	ruleCookieWritten = "inject.cookie.reflected"
)

// breaks are the line breaks tried: CR LF, a bare LF or CR (which some
// servers and proxies accept), the same encoded once more (for applications
// that decode twice), and U+560A U+560D, whose low bytes are LF and CR
// (servers that truncate characters to bytes).
var breaks = []struct{ name, seq string }{
	{"crlf", "\r\n"},
	{"lf", "\n"},
	{"cr", "\r"},
	{"double-encoded", "%0d%0a"},
	{"unicode-truncation", "嘊嘍"},
}

// Check tests each injection point for CRLF injection: it first checks
// whether the parameter's value is written into a response header (a
// marker appended to it shows up there), and if so appends a line break and
// a header of its own. The header appearing in the response is the finding.
// Where the value is written into a Set-Cookie header and no line break
// gets through, it appends "; " and an attribute of its own: the attribute
// in the header unencoded is cookie attribute injection; the value alone
// is input that sets a cookie (cookie poisoning).
type Check struct{}

func (Check) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.crlf",
		Name: "CRLF and cookie injection",
		Description: "For parameters written into response headers, injects line breaks followed by a header, " +
			"and reports those where the header appears (HTTP response splitting); for those written into a " +
			"Set-Cookie header, an attribute after a semicolon (cookie attribute injection), or the value alone " +
			"(cookie poisoning).",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Escalates:     []engine.Escalation{engine.FormsEscalation},
		Tags:          []string{"injection", "crlf", "headers", "cookies"},
		Rules:         []string{rule, ruleCookieAttr, ruleCookieWritten},
	}
}

func (Check) Run(ctx context.Context, env *engine.Env) error {
	cookieSeen := map[string]bool{}
	for _, p := range facts.InjectionPoints(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !env.AllowsPoint(p) || p.Location == inject.LocHeader {
			continue
		}
		if f := test(ctx, env, p); f != nil {
			// A cookie one parameter sets on every page is one finding.
			if f.RuleID != rule {
				k := f.RuleID + "|" + p.Name + "|" + f.Key
				if cookieSeen[k] {
					continue
				}
				cookieSeen[k] = true
			}
			env.Emit(*f)
		}
	}
	return nil
}

func send(ctx context.Context, env *engine.Env, p inject.Point, payload string) (*httpx.Exchange, error) {
	req, err := p.Build(ctx, payload, inject.Append)
	if err != nil {
		return nil, err
	}
	return env.HTTP.Do(req)
}

// inHeaders reports whether s appears in any response header value.
func inHeaders(h http.Header, s string) bool {
	for _, vs := range h {
		for _, v := range vs {
			if strings.Contains(v, s) {
				return true
			}
		}
	}
	return false
}

func test(ctx context.Context, env *engine.Env, p inject.Point) *finding.Finding {
	marker := inject.Token(8)
	ex, err := send(ctx, env, p, marker)
	if err != nil || !inHeaders(ex.Response.Header, marker) {
		return nil // not written into a header
	}
	for _, b := range breaks {
		if ctx.Err() != nil {
			return nil
		}
		name := "X-Yawast-" + inject.Letters(8)
		value := inject.Token(8)
		payload := b.seq + name + ": " + value
		ex, err := send(ctx, env, p, payload)
		if err != nil || ex.Response.Header.Get(name) != value {
			continue
		}
		ev := ex.Evidence()
		ev.Payload = payload
		ev.Highlight = name + ": " + value
		ev.Data = map[string]string{"technique": b.name}
		return &finding.Finding{
			RuleID: rule, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: p.URL.String(), Method: p.Method, Parameter: p.Name, ParameterIn: string(p.Location)},
			Evidence: ev,
		}
	}
	return cookieTest(ctx, env, p, ex, marker)
}

// setCookieWith returns the Set-Cookie header holding s, and the cookie's
// name.
func setCookieWith(h http.Header, s string) (string, string) {
	for _, v := range h.Values("Set-Cookie") {
		if strings.Contains(v, s) {
			name, _, _ := strings.Cut(v, "=")
			return v, strings.TrimSpace(name)
		}
	}
	return "", ""
}

// cookieTest checks a value written into a Set-Cookie header (marked shows
// the marker there) for attribute injection, else reports the cookie it
// sets.
func cookieTest(ctx context.Context, env *engine.Env, p inject.Point, marked *httpx.Exchange, marker string) *finding.Finding {
	header, cookie := setCookieWith(marked.Response.Header, marker)
	if header == "" {
		return nil
	}
	loc := finding.Location{URL: p.URL.String(), Method: p.Method, Parameter: p.Name, ParameterIn: string(p.Location)}
	attr := "Yw" + inject.Letters(6) + "=" + inject.Token(6)
	payload := inject.Token(8) + "; " + attr
	if ex, err := send(ctx, env, p, payload); err == nil {
		if h, _ := setCookieWith(ex.Response.Header, "; "+attr); h != "" {
			ev := ex.Evidence()
			ev.Payload = payload
			ev.Highlight = "; " + attr
			ev.Data = map[string]string{"cookie": cookie, "set_cookie": h,
				"how": "the input's semicolon and the attribute after it came back in the Set-Cookie header unencoded: " +
					"it can add attributes (Domain, Path, Max-Age) to the " + cookie + " cookie"}
			return &finding.Finding{RuleID: ruleCookieAttr, Confidence: finding.ConfidenceCertain, Location: loc, Key: cookie, Evidence: ev}
		}
	}
	ev := marked.Evidence()
	ev.Payload = marker
	ev.Highlight = marker
	ev.Data = map[string]string{"cookie": cookie, "set_cookie": header,
		"how": "the input's value came back as the value of the " + cookie + " cookie"}
	return &finding.Finding{RuleID: ruleCookieWritten, Confidence: finding.ConfidenceCertain, Location: loc, Key: cookie, Evidence: ev}
}
