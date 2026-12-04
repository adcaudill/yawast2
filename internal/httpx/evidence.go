package httpx

import (
	"net/http"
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
		URL:     e.Request.URL.String(),
		Headers: cloneHeaders(e.Request.Header),
	}
	req.Body, req.Truncated = clip(e.RequestBody)

	resp := &finding.HTTPMessage{
		Status:  e.Response.StatusCode,
		Headers: cloneHeaders(e.Response.Header),
	}
	resp.Body, resp.Truncated = clip(e.Body)
	resp.Truncated = resp.Truncated || e.Truncated

	return finding.Evidence{Request: req, Response: resp}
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
