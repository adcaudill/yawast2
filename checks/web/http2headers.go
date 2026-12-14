package web

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/h2raw"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(HTTP2Headers{}) }

const (
	ruleH2ConnAccepted = "http.http2.connection-header"
	ruleH2ConnSent     = "http.http2.connection-header-sent"
	ruleH2CRLF         = "http.http2.crlf-header"
)

// connectionFields are the header fields HTTP/2 forbids, as connection
// options belong to HTTP/1.1 (RFC 9113, 8.2.2).
var connectionFields = map[string]bool{"connection": true, "keep-alive": true, "proxy-connection": true,
	"transfer-encoding": true, "upgrade": true}

// h2Timeout bounds one raw HTTP/2 exchange.
const h2Timeout = 10 * time.Second

// HTTP2Headers tests how the server treats header fields HTTP/2 forbids
// (RFC 9113, 8.2): a request that carries them is malformed, and a server
// must refuse it (a stream error, or 400), as a front end that turns
// HTTP/2 into HTTP/1.1 for the server behind it passes them on, where they
// mean something:
//
//   - connection-specific fields: connection and keep-alive (not
//     transfer-encoding, which could make a downgrading front end's
//     backend wait for a body and take the next request as one: request
//     smuggling, which this check doesn't attempt);
//   - a line break in a field's value, followed by a header of yawast's
//     own (downgraded, it could add a header; never a request);
//
// and connection-specific fields in the server's own HTTP/2 responses.
// Each request goes on a connection of its own; a GET of the target's
// path, answered as the plain request was, is a request taken.
type HTTP2Headers struct{}

func (HTTP2Headers) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.http2-headers",
		Name: "HTTP/2 forbidden header fields",
		Description: "Over HTTP/2, sends a request with connection-specific header fields, and one with a line break " +
			"in a header value, and reports a server that answers either as it answers a plain request; also " +
			"connection-specific fields in its responses.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"http2", "headers"},
		Rules:         []string{ruleH2ConnAccepted, ruleH2ConnSent, ruleH2CRLF},
	}
}

func (HTTP2Headers) Run(ctx context.Context, env *engine.Env) error {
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
	if t.RawQuery != "" {
		path += "?" + t.RawQuery
	}
	get := func(extra []h2raw.Field) (*h2raw.Response, error) {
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
		return h2raw.Get(ctx, c, t.Host, path, extra, h2Timeout)
	}
	base, err := get(nil)
	if err != nil || base.Refused() || base.Status >= 400 {
		return nil // nothing to compare with
	}
	emit := func(rule string, data map[string]string) {
		env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: t.String(), Method: "GET"}, Key: rule,
			Evidence: finding.Evidence{Data: data}})
	}
	var sent []string
	for _, f := range base.Headers {
		if connectionFields[strings.ToLower(f.Name)] {
			sent = append(sent, f.Name+": "+f.Value)
		}
	}
	if len(sent) > 0 {
		emit(ruleH2ConnSent, map[string]string{"fields": strings.Join(sent, "; ")})
	}
	answered := func(r *h2raw.Response) bool { return r != nil && !r.Refused() && r.Status == base.Status }
	conn := []h2raw.Field{{Name: "connection", Value: "keep-alive"}, {Name: "keep-alive", Value: "timeout=5"}}
	if r, err := get(conn); err == nil && answered(r) {
		emit(ruleH2ConnAccepted, map[string]string{"sent": "connection: keep-alive; keep-alive: timeout=5",
			"status": strconv.Itoa(r.Status)})
	}
	name := "x-yawast-" + strings.ToLower(inject.Letters(6))
	value := "a\r\n" + name + ": " + strings.ToLower(inject.Letters(8))
	if r, err := get([]h2raw.Field{{Name: "x-yawast", Value: value}}); err == nil && answered(r) {
		emit(ruleH2CRLF, map[string]string{"sent": strconv.Quote("x-yawast: " + value), "status": strconv.Itoa(r.Status)})
	}
	return nil
}

// errNotH2 is a connection that didn't negotiate HTTP/2.
var errNotH2 = errorString("the server didn't negotiate h2")

type errorString string

func (e errorString) Error() string { return string(e) }
