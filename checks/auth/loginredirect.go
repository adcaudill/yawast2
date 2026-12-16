package auth

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(LoginRedirect{}) }

const ruleLoginRedirect = "auth.login.open-redirect"

// maxRedirectNames bounds the parameter names tried on the sign-in page:
// each is a sign-in.
const maxRedirectNames = 6

// redirectNames are the names sign-in pages most often take the page to
// go to afterwards by, tried after those the site itself uses.
var redirectNames = []string{"next", "returnUrl", "return_to", "redirect", "redirect_to", "continue", "returnTo", "url", "goto", "dest"}

// redirectish matches a parameter name that may say where to go next.
var redirectish = regexp.MustCompile(`(?i)next|return|redir|continue|goto|dest|target|^url$|back|came_?from|forward|success`)

// LoginRedirect finds a sign-in page that sends the browser, once signed
// in, wherever a parameter of its URL says: anyone's link to the site's
// real sign-in page then hands the signed-in visitor to a page of the
// attacker's, which can ask for the password again or show anything as the
// site.
//
// It signs the scan's account in, in a browser context of its own, at the
// sign-in page with a parameter set: first to a path on the site of its own
// (the site honors the name if the browser goes there), then, for the first
// name honored, to another host three ways (https://H/, //H/, and /\\H/).
// The host is a made-up one under .invalid, and the browser's request to it
// is answered in the browser: nothing is contacted. The names tried are the
// sign-in page's own (its query, its hidden fields, the one a signed-in
// page sends a visitor to sign in with), then common ones, up to six.
type LoginRedirect struct{}

func (LoginRedirect) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.login-redirect",
		Name: "Redirect after sign-in",
		Description: "Signs the scan's account in at the sign-in page with next=, returnUrl=, and the like (the page's own " +
			"first) pointing at the site, then at another host: the browser sent there once signed in is an open " +
			"redirect after sign-in. The other host is made up; nothing is contacted.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"auth", "browser", "redirect"},
		Rules:         []string{ruleLoginRedirect},
	}
}

func (LoginRedirect) Run(ctx context.Context, env *engine.Env) error {
	acct := env.Settings.Auth.Primary()
	if acct == nil || acct.Form == nil || acct.MagicLink != nil || acct.Passkey != nil {
		return nil
	}
	pool, done := env.Browser()
	defer done()
	if !pool.Available() {
		return nil
	}
	first, problem := signInAccount(ctx, env, acct, signInApart)
	if problem != "" || first.page == nil {
		return nil
	}
	r := &redirector{env: env, pool: pool, acct: acct, page: first.page}
	tried := 0
	for _, name := range r.names(ctx, first) {
		if ctx.Err() != nil || tried == maxRedirectNames {
			return nil
		}
		tried++
		path := "/yawast-next-" + strings.ToLower(inject.Letters(8))
		if !r.lands(ctx, name, path, func(u *url.URL) bool {
			return strings.EqualFold(u.Host, env.Target.Host) && u.Path == path
		}) {
			continue
		}
		host := "yw" + strings.ToLower(inject.Letters(10)) + ".invalid"
		for _, v := range []string{"https://" + host + "/", "//" + host + "/", `/\` + host + "/"} {
			if r.lands(ctx, name, v, func(u *url.URL) bool { return strings.EqualFold(u.Hostname(), host) }) {
				u := r.with(name, v)
				env.Emit(finding.Finding{RuleID: ruleLoginRedirect, Confidence: finding.ConfidenceCertain,
					Location: finding.Location{URL: u, Parameter: name},
					Evidence: finding.Evidence{Payload: v, Data: map[string]string{"parameter": name, "value": v, "sign_in_page": u,
						"how": "signed in at " + u + ", the browser was sent on to " + v + ", a host of yawast's own " +
							"(made up: the request was answered in the browser)"}}})
				return nil
			}
		}
		env.Note("the sign-in page honors " + name + "= for pages on the site, and refused it for other hosts")
		return nil
	}
	return nil
}

type redirector struct {
	env  *engine.Env
	pool *browser.Pool
	acct *auth.Account
	page *url.URL
}

// with is the sign-in page with name set to v.
func (r *redirector) with(name, v string) string {
	u := *r.page
	q := u.Query()
	q.Set(name, v)
	u.RawQuery = q.Encode()
	return u.String()
}

// names returns the parameter names to try, the site's own first.
func (r *redirector) names(ctx context.Context, first *signedIn) []string {
	var out []string
	add := func(n string) {
		if n != "" && redirectish.MatchString(n) && !slices.ContainsFunc(out, func(o string) bool { return strings.EqualFold(o, n) }) {
			out = append(out, n)
		}
	}
	for n := range r.page.Query() {
		add(n)
	}
	// The sign-in form's hidden fields (Django's next).
	for _, f := range engine.Slice(r.env.KB, facts.Forms) {
		if f.Page != nil && f.Page.Path == r.page.Path {
			for _, fl := range f.Form.Fields {
				if fl.Type == "hidden" {
					add(fl.Name)
				}
			}
		}
	}
	if ex, err := r.env.HTTP.Get(httpx.Anonymous(ctx), r.page.String()); err == nil {
		_, forms := htmlx.Parse(ex.Request.URL, ex.Body)
		for _, f := range forms {
			for _, fl := range f.Fields {
				if fl.Type == "hidden" {
					add(fl.Name)
				}
			}
		}
	}
	// Where a signed-in page sends a visitor: /login?next=/account.
	if first.landing != "" {
		if req, err := http.NewRequestWithContext(httpx.Anonymous(ctx), http.MethodGet, first.landing, nil); err == nil {
			if ex, err := r.env.HTTP.Do(req); err == nil {
				if loc, err := ex.Request.URL.Parse(ex.Response.Header.Get("Location")); err == nil && loc.Path == r.page.Path {
					for n := range loc.Query() {
						add(n)
					}
				}
			}
		}
	}
	for _, n := range redirectNames {
		add(n)
	}
	return out
}

// lands signs in at the sign-in page with name set to v, in a browser
// context of its own, and reports whether the browser then asked for a
// page went accepts. Requests to hosts other than the site's are answered
// in the browser.
func (r *redirector) lands(ctx context.Context, name, v string, went func(*url.URL) bool) bool {
	tab, err := r.pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return false
	}
	defer tab.Close()
	site := r.env.Target.Hostname()
	var mu sync.Mutex
	seen := false
	tap, err := tab.StartTap(func(o browser.Outbound) bool {
		u, err := url.Parse(o.URL)
		if err != nil {
			return false
		}
		if went(u) {
			mu.Lock()
			seen = true
			mu.Unlock()
		}
		return !strings.EqualFold(u.Hostname(), site) // nothing leaves for another host
	})
	if err != nil {
		return false
	}
	defer tap.Stop()
	trial := *r.acct
	form := *r.acct.Form
	form.URL = r.with(name, v)
	trial.Form = &form
	if _, problem := signInWith(ctx, r.env, tab, &trial, trial.User(), trial.Password(), false); problem != "" {
		r.env.Log.Debug("signing in with a redirect parameter", "name", name, "problem", problem)
	}
	tab.Settle(ctx)
	mu.Lock()
	defer mu.Unlock()
	return seen
}
