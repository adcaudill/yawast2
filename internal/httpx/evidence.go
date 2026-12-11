package httpx

import (
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/adcaudill/yawast2/pkg/finding"
)

// evidenceBodyLimit bounds bodies stored in findings, keeping reports small
// enough for CI logs and LLM context windows.
const evidenceBodyLimit = 4 << 10

// Evidence converts the exchange into finding evidence, truncating bodies.
func (e *Exchange) Evidence() finding.Evidence {
	req := &finding.HTTPMessage{
		Method:  e.Request.Method,
		URL:     e.redact(ShownURL(e.Request.URL)),
		Headers: cloneHeaders(e.Request.Header),
	}
	for k, vs := range req.Headers {
		for i, v := range vs {
			if strings.EqualFold(k, "Cookie") {
				req.Headers[k][i] = e.redactCookies(v)
			} else {
				req.Headers[k][i] = e.redact(v)
			}
		}
	}
	req.Body, req.Truncated = clip(e.RequestBody)
	req.Body = e.redact(req.Body)

	resp := &finding.HTTPMessage{
		Status:  e.Response.StatusCode,
		Headers: cloneHeaders(e.Response.Header),
	}
	resp.Body, resp.Truncated = clip(e.Body)
	resp.Truncated = resp.Truncated || e.Truncated
	// Responses can echo credentials too (debug pages, Set-Cookie).
	resp.Body = e.redact(resp.Body)
	for k, vs := range resp.Headers {
		for i, v := range vs {
			resp.Headers[k][i] = e.redact(v)
		}
	}

	return finding.Evidence{Request: req, Response: resp}
}

// redact replaces the session's secrets (cookie values, tokens, the
// password) in s, longest first, so one secret inside another is not
// partly revealed.
func (e *Exchange) redact(s string) string {
	secrets := slices.Clone(e.secrets)
	slices.SortFunc(secrets, func(a, b string) int { return len(b) - len(a) })
	for _, secret := range secrets {
		if len(secret) >= 4 {
			s = strings.ReplaceAll(s, secret, "[redacted]")
		}
	}
	return s
}

// redactCookies redacts a Cookie header cookie by cookie: a value that is a
// secret is replaced whole; others (a probe's payload) are kept.
func (e *Exchange) redactCookies(h string) string {
	if len(e.secrets) == 0 {
		return h
	}
	parts := strings.Split(h, ";")
	for i, part := range parts {
		name, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && slices.Contains(e.secrets, value) {
			parts[i] = name + "=[redacted]"
		} else {
			parts[i] = e.redact(strings.TrimSpace(part))
		}
	}
	return strings.Join(parts, "; ")
}

func cloneHeaders(h http.Header) map[string][]string {
	if len(h) == 0 {
		return nil
	}
	return h.Clone()
}

func clip(b []byte) (string, bool) {
	if len(b) <= evidenceBodyLimit {
		return toValidUTF8(b), false
	}
	return toValidUTF8(b[:evidenceBodyLimit]), true
}

func toValidUTF8(b []byte) string {
	return strings.ToValidUTF8(string(b), "\uFFFD")
}

// Exchange returns the exchange, labeled, as related evidence.
func (e *Exchange) Exchange(label string) finding.Exchange {
	ev := e.Evidence()
	return finding.Exchange{Label: label, Request: ev.Request, Response: ev.Response}
}

// ShownURL writes u as the request went: a URL whose path is sent as is
// (Opaque, "/admin/..;/x" that net/url would clean) is written by net/url
// without its host ("http:/admin/realms"), though the request had one.
func ShownURL(u *url.URL) string {
	if u.Opaque != "" && strings.HasPrefix(u.Opaque, "/") && !strings.HasPrefix(u.Opaque, "//") && u.Host != "" {
		s := u.Scheme + "://" + u.Host + u.Opaque
		if u.RawQuery != "" {
			s += "?" + u.RawQuery
		}
		return s
	}
	return u.String()
}
