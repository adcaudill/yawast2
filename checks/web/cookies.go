package web

import (
	"context"
	"net/http"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Cookies{}) }

const (
	ruleCookieSecure   = "http.cookies.secure.missing"
	ruleCookieHTTPOnly = "http.cookies.httponly.missing"
	ruleCookieSameSite = "http.cookies.samesite.missing"
)

// Cookies inspects cookie attributes on every collected response.
type Cookies struct{}

func (Cookies) Meta() engine.Meta {
	return engine.Meta{
		ID:            "http.cookies",
		Name:          "Cookie attributes",
		Description:   "Checks cookies set by the target for missing Secure, HttpOnly, and SameSite attributes.",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Passive,
		Tags:          []string{"cookies"},
		Rules:         []string{ruleCookieSecure, ruleCookieHTTPOnly, ruleCookieSameSite},
	}
}

func (Cookies) Run(_ context.Context, env *engine.Env) error {
	pages := engine.Slice(env.KB, facts.Pages)
	if len(pages) == 0 {
		if root, ok := engine.Get(env.KB, facts.Root); ok {
			pages = []*httpx.Exchange{root}
		}
	}
	// Report each cookie/rule pair once, at the first page that set it.
	seen := map[string]bool{}
	for _, ex := range pages {
		https := strings.EqualFold(ex.Request.URL.Scheme, "https")
		for _, raw := range ex.Response.Header.Values("Set-Cookie") {
			c, err := http.ParseSetCookie(raw)
			if err != nil {
				continue
			}
			emit := func(rule string) {
				k := rule + "|" + c.Name
				if seen[k] {
					return
				}
				seen[k] = true
				ev := ex.Evidence()
				ev.Highlight = "Set-Cookie: " + raw
				env.Emit(finding.Finding{
					RuleID:     rule,
					Confidence: finding.ConfidenceCertain,
					Location:   finding.Location{URL: ex.Request.URL.String(), Method: ex.Request.Method},
					Key:        c.Name,
					Evidence:   ev,
				})
			}
			if https && !c.Secure {
				emit(ruleCookieSecure)
			}
			if !c.HttpOnly {
				emit(ruleCookieHTTPOnly)
			}
			// Absent leaves SameSite zero; a bare or unrecognized attribute
			// parses as SameSiteDefaultMode. Both defer to browser defaults.
			if c.SameSite == 0 || c.SameSite == http.SameSiteDefaultMode {
				emit(ruleCookieSameSite)
			}
		}
	}
	return nil
}
