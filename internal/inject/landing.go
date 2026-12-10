package inject

import (
	"context"
	"net/http"
	"strings"

	"github.com/adcaudill/yawast2/internal/httpx"
)

// Landing returns the page a form submission's answer shows: for a POST,
// PUT, or PATCH answered with a redirect on the same site (post, redirect,
// get), the page it leads to, fetched; else the answer itself. A value a
// form saves and the next page shows (Juice Shop's /profile, which
// evaluates #{...} in the username it then shows) is judged there.
func Landing(ctx context.Context, c *httpx.Client, ex *httpx.Exchange) *httpx.Exchange {
	if ex == nil {
		return ex
	}
	switch ex.Request.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
	default:
		return ex
	}
	if s := ex.Response.StatusCode; s < 300 || s >= 400 {
		return ex
	}
	loc, err := ex.Request.URL.Parse(ex.Response.Header.Get("Location"))
	if err != nil || ex.Response.Header.Get("Location") == "" || !strings.EqualFold(loc.Host, ex.Request.URL.Host) {
		return ex
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, loc.String(), nil)
	if err != nil {
		return ex
	}
	landing, err := c.Do(req)
	if err != nil {
		return ex
	}
	return landing
}
