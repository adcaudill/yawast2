package redirect

import (
	"context"
	"net/url"
	"slices"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(ExitWarning{}) }

const ruleNoExitWarning = "http.redirect.no-exit-warning"

// maxRedirectors bounds the site's redirecting links opened.
const maxRedirectors = 8

// ExitWarning opens the site's own links that lead to another site
// through it (a link on the site whose query holds the other site's
// address: /out?url=https://..., /redirect?to=...), once each, and reports
// one that sends the browser there at once (a redirect, a meta refresh, a
// script) rather than a page saying where it leads, with a way back (OWASP
// ASVS V3.7.3). The links are the site's, as a visitor would follow them;
// no address of yawast's is sent.
type ExitWarning struct{}

func (ExitWarning) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.redirect-exit-warning",
		Name: "Leaving the site without a warning",
		Description: "Opens the site's own links that lead to another site through it (/out?url=...), once each, and reports " +
			"one that sends the browser there at once, without a page saying where it leads.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Safe,
		Tags:          []string{"redirect"},
		Rules:         []string{ruleNoExitWarning},
	}
}

// exitTarget returns the other site's address a link on the site carries
// in its query, or "".
func exitTarget(u *url.URL, site string) string {
	for _, vs := range u.Query() {
		for _, v := range vs {
			lv := strings.ToLower(v)
			if !strings.HasPrefix(lv, "http://") && !strings.HasPrefix(lv, "https://") && !strings.HasPrefix(lv, "//") {
				continue
			}
			t, err := url.Parse(v)
			if err != nil || t.Hostname() == "" || strings.EqualFold(t.Hostname(), site) || strings.HasSuffix(strings.ToLower(t.Hostname()), "."+strings.ToLower(site)) {
				continue
			}
			return v
		}
	}
	return ""
}

// oauthParams are a sign-in's redirect parameters: a sign-in sends the
// browser back to the application it came from, by design.
var oauthParams = []string{"redirect_uri", "client_id", "response_type", "samlrequest", "relaystate", "post_logout_redirect_uri", "service"}

func (ExitWarning) Run(ctx context.Context, env *engine.Env) error {
	site := env.Target.Hostname()
	seen := map[string]bool{}
	var links []*url.URL
	add := func(u *url.URL) {
		if u == nil || !strings.EqualFold(u.Hostname(), site) || exitTarget(u, site) == "" {
			return
		}
		q := u.Query()
		for _, p := range oauthParams {
			if q.Has(p) || q.Has(strings.ToUpper(p)) {
				return
			}
		}
		names := make([]string, 0, len(q))
		for k := range q {
			names = append(names, k)
		}
		slices.Sort(names)
		key := u.Path + "?" + strings.Join(names, "&")
		if seen[key] || len(links) >= maxRedirectors {
			return
		}
		seen[key] = true
		links = append(links, u)
	}
	for _, ex := range facts.SortedPages(env.KB) {
		add(ex.Request.URL)
		if !strings.Contains(ex.Response.Header.Get("Content-Type"), "html") {
			continue
		}
		ls, _ := htmlx.ParseLinks(ex.Request.URL, ex.Body)
		for _, l := range ls {
			if l.Anchor {
				add(l.URL)
			}
		}
	}
	for _, u := range links {
		if ctx.Err() != nil {
			break
		}
		target := exitTarget(u, site)
		ex, err := env.HTTP.Get(ctx, u.String())
		if err != nil {
			continue
		}
		how, highlight, conf := redirectsTo(ex, targetHost(u, target))
		if how == "" {
			continue
		}
		ev := ex.Evidence()
		ev.Highlight = highlight
		ev.Data = map[string]string{"to": target, "how": how,
			"why": "the site's link sends the browser to another site at once, without a page saying where it leads"}
		env.Emit(finding.Finding{RuleID: ruleNoExitWarning, Confidence: min(conf, finding.ConfidenceFirm),
			Location: finding.Location{URL: u.String()}, Key: u.Path, Evidence: ev})
	}
	return nil
}
