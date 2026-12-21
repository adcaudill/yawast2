package auth

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(DefaultCredentials{}) }

const ruleDefaultCreds = "auth.default-credentials" //nolint:gosec // a rule ID, not a credential

// credential is a username and password to try.
type credential struct{ user, pass string }

// genericCredentials are tried on every sign-in form: the defaults
// installers and appliances ship with most often. Few, so that with the
// scan's other guessed sign-ins no account nears a lockout.
var genericCredentials = []credential{
	{"admin", "admin"}, {"administrator", "administrator"}, {"root", "root"}, {"test", "test"}, {"guest", "guest"},
}

// productCredentials are vendors' documented defaults, tried where the
// sign-in page names the product.
var productCredentials = []struct {
	product string
	page    *regexp.Regexp
	creds   []credential
}{
	{"Grafana", regexp.MustCompile(`(?i)grafana`), []credential{{"admin", "admin"}}},
	{"Zabbix", regexp.MustCompile(`(?i)zabbix`), []credential{{"Admin", "zabbix"}}},
	{"GLPI", regexp.MustCompile(`(?i)\bglpi\b`), []credential{{"glpi", "glpi"}}},
	{"SonarQube", regexp.MustCompile(`(?i)sonarqube`), []credential{{"admin", "admin"}}},
	{"Nexus Repository", regexp.MustCompile(`(?i)nexus repository`), []credential{{"admin", "admin123"}}},
	{"Splunk", regexp.MustCompile(`(?i)splunk`), []credential{{"admin", "changeme"}}},
	{"Graylog", regexp.MustCompile(`(?i)graylog`), []credential{{"admin", "admin"}}},
	{"Apache Airflow", regexp.MustCompile(`(?i)airflow`), []credential{{"airflow", "airflow"}, {"admin", "admin"}}},
	{"RabbitMQ", regexp.MustCompile(`(?i)rabbitmq`), []credential{{"guest", "guest"}}},
	{"pfSense", regexp.MustCompile(`(?i)pfsense`), []credential{{"admin", "pfsense"}}},
	{"Cacti", regexp.MustCompile(`(?i)\bcacti\b`), []credential{{"admin", "admin"}}},
	{"DVWA", regexp.MustCompile(`(?i)damn vulnerable web app`), []credential{{"admin", "password"}}},
	{"BookStack", regexp.MustCompile(`(?i)bookstack`), []credential{{"admin@admin.com", "password"}}},
}

// maxDefaultCredForms bounds the sign-in forms tried.
const maxDefaultCredForms = 5

// signOutText recognizes a sign-out control by its text.
var signOutText = regexp.MustCompile(`(?i)\b(?:sign|log)[\s_-]?(?:out|off)\b`)

// DefaultCredentials tries a few default accounts on the site's sign-in
// forms: the product's documented defaults, where the page names one, then
// a handful of generic pairs (admin/admin, root/root, ...). Each
// attempt loads the page afresh, for its cookies and form token, and is
// sent without the scan's session. The scan's own accounts are never
// tried (their passwords are known: a guess is only a failed sign-in), and
// failed sign-ins share a budget with user enumeration, so no account gets
// more than maxAttempts guesses in a scan: under the common lockout limit
// of five. This check takes at most one of them per account, leaving user
// enumeration the samples it needs, so the forms most likely to have a
// default account go first (rankSignIns), and each account's most common
// default.
//
// A sign-in counts only when the response differs from a random
// account's, and, with the session it set, the page it leads to shows a
// sign-out control and no password field, where the same page without the
// session doesn't show one. That session is then signed out, and nothing
// else is done with it.
type DefaultCredentials struct{}

func (DefaultCredentials) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.default-credentials",
		Name: "Default credentials",
		Description: "Tries a product's documented default account, where the sign-in page names it, and a few " +
			"generic ones (admin/admin, administrator/administrator, root/root, test/test, guest/guest) on the site's " +
			"sign-in forms, one guess per account, within a budget shared with user enumeration that stays under " +
			"account lockout. A sign-in is confirmed, then signed out.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Intrusive,
		Tags:          []string{"auth"},
		Rules:         []string{ruleDefaultCreds},
	}
}

func (DefaultCredentials) Run(ctx context.Context, env *engine.Env) error {
	skip := map[string]bool{}
	if cfg := env.Settings.Auth; cfg != nil {
		for _, a := range cfg.Accounts {
			skip[strings.ToLower(a.User())] = true
		}
	}
	b := guessBudget(env)
	forms := rankSignIns(ctx, env)
	if len(forms) > maxDefaultCredForms {
		env.Note(fmt.Sprintf("default credentials were tried on %d of the site's %d sign-in forms: products' and "+
			"admin consoles' first", maxDefaultCredForms, len(forms)))
		forms = forms[:maxDefaultCredForms]
	}
	for _, f := range forms {
		if err := ctx.Err(); err != nil {
			return err
		}
		if fd := tryDefaults(ctx, env, f, b, skip); fd != nil {
			env.Emit(*fd)
		}
	}
	return nil
}

// adminPath recognizes the paths of admin consoles' sign-in pages.
var adminPath = regexp.MustCompile(`(?i)admin|console|manage|panel|backend|dashboard|/cp\b`)

// rankSignIns returns the site's sign-in forms, one per action, those most
// likely to have a default account first: a product's (whose page names
// one with documented defaults), then admin consoles', then the rest. The
// budget of guesses per account is the scan's, so the order matters.
func rankSignIns(ctx context.Context, env *engine.Env) []facts.Form {
	type ranked struct {
		f     facts.Form
		score int
	}
	var out []ranked
	seen := map[string]bool{}
	forms := engine.Slice(env.KB, facts.Forms)
	// The sign-in page the scan signed in on: a crawl that was signed in
	// never saw its form (BookStack's /login sends a signed-in visitor
	// home), so it's read again, signed out.
	if info, ok := engine.Get(env.KB, facts.Session); ok && info.LoginURL != nil {
		if ex, err := env.HTTP.Get(httpx.Unwatched(httpx.Anonymous(ctx)), info.LoginURL.String()); err == nil && ex.Response.StatusCode == 200 {
			_, fs := htmlx.Parse(ex.Request.URL, ex.Body)
			for _, f := range fs {
				forms = append(forms, facts.Form{Page: ex.Request.URL, Form: f})
			}
		}
	}
	for _, f := range forms {
		t, ok := classify(f)
		if !ok || t.kind != "login" || t.point.Body == nil || f.Page == nil {
			continue
		}
		key := f.Form.Action.Scheme + "://" + f.Form.Action.Host + f.Form.Action.Path
		if seen[key] {
			continue
		}
		seen[key] = true
		score := 0
		if adminPath.MatchString(f.Page.Path) || adminPath.MatchString(f.Form.Action.Path) {
			score = 1
		}
		if len(out) < 4*maxDefaultCredForms {
			if ex, err := env.HTTP.Get(httpx.Unwatched(httpx.Anonymous(ctx)), f.Page.String()); err == nil && productOf(ex.Body) != "" {
				score = 2
			}
		}
		out = append(out, ranked{f, score})
	}
	// Ties in a fixed order, shorter paths first (a site's own console
	// before a section's), so a scan tries the same forms each time.
	slices.SortStableFunc(out, func(a, b ranked) int {
		if a.score != b.score {
			return b.score - a.score
		}
		pa, pb := a.f.Form.Action.Path, b.f.Form.Action.Path
		if len(pa) != len(pb) {
			return len(pa) - len(pb)
		}
		return strings.Compare(pa, pb)
	})
	result := make([]facts.Form, len(out))
	for i, r := range out {
		result[i] = r.f
	}
	return result
}

// productOf names the product a sign-in page is for, among those with
// documented defaults.
func productOf(page []byte) string {
	for _, pc := range productCredentials {
		if pc.page.Match(page) {
			return pc.product
		}
	}
	return ""
}

// attempt is one sign-in sent, and the session it left.
type attempt struct {
	ex      *httpx.Exchange
	cookies string // the page's cookies, then those the response set
	page    []byte // the sign-in page, as loaded for this attempt
}

// defaultSignIn loads the form's page afresh (its cookies, and a new form token)
// and submits the form with user and pass, without the scan's session.
func defaultSignIn(ctx context.Context, env *engine.Env, f facts.Form, user, pass string) (*attempt, error) {
	actx := httpx.Unwatched(httpx.Anonymous(ctx))
	pageEx, err := env.HTTP.Get(actx, f.Page.String())
	if err != nil {
		return nil, err
	}
	fresh := f
	_, forms := htmlx.Parse(f.Page, pageEx.Body)
	for _, ff := range forms {
		if ff.Action != nil && ff.Action.Path == f.Form.Action.Path && passwordField(ff) != "" {
			fresh.Form = ff
			break
		}
	}
	t, ok := classify(fresh)
	if !ok || t.point.Body == nil {
		return nil, errNoForm
	}
	jar := cookieJar{}
	jar.add(pageEx.Response.Cookies())
	p := t.point
	p.Body.Set(passwordField(fresh.Form), pass)
	p.Header = p.Header.Clone()
	if p.Header == nil {
		p.Header = http.Header{}
	}
	if c := jar.header(); c != "" {
		p.Header.Set("Cookie", c)
	}
	req, err := p.Build(actx, user, inject.Replace)
	if err != nil {
		return nil, err
	}
	ex, err := env.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	jar.add(ex.Response.Cookies())
	return &attempt{ex: ex, cookies: jar.header(), page: pageEx.Body}, nil
}

// errNoForm is a page that no longer has the sign-in form.
var errNoForm = &formGone{}

type formGone struct{}

func (*formGone) Error() string { return "the sign-in form is no longer on its page" }

// passwordField names a form's password field (decoys aside).
func passwordField(f htmlx.Form) string {
	for _, fld := range f.Fields {
		if fld.Type == "password" && !decoyField.MatchString(fld.Name) {
			return fld.Name
		}
	}
	return ""
}

// defaultSignedIn checks a sign-in's session: the page it leads to (its
// redirect, or the site's root) shows, with the session, a sign-out
// control and no password field, and without it no sign-out control. It
// returns that page's sign-out request, if there is one to send.
func defaultSignedIn(ctx context.Context, env *engine.Env, a *attempt) (bool, *http.Request) {
	landing := env.Target
	if loc := a.ex.Response.Header.Get("Location"); a.ex.Response.StatusCode/100 == 3 && loc != "" {
		if u, err := a.ex.Request.URL.Parse(loc); err == nil && sameHost(u, env.Target) {
			landing = u
		}
	}
	with, err := env.HTTP.Get(httpx.Unwatched(httpx.WithSession(ctx, &httpx.Session{Cookie: a.cookies})), landing.String())
	if err != nil || passwordInput.Match(with.Body) {
		return false, nil
	}
	out := signOutRequest(ctx, with)
	if out == nil {
		return false, nil
	}
	without, err := env.HTTP.Get(httpx.Unwatched(httpx.Anonymous(ctx)), landing.String())
	if err != nil || signOutRequest(ctx, without) != nil {
		return false, nil
	}
	return true, out
}

// sameHost reports two URLs on one host.
func sameHost(a, b *url.URL) bool { return strings.EqualFold(a.Host, b.Host) }

// signOutRequest finds a page's sign-out control: a link, or a form, whose
// URL or text says it signs out.
func signOutRequest(ctx context.Context, ex *httpx.Exchange) *http.Request {
	if ex.Response.StatusCode != http.StatusOK {
		return nil
	}
	links, forms := htmlx.ParseLinks(ex.Request.URL, ex.Body)
	for _, l := range links {
		if l.Anchor && sameHost(l.URL, ex.Request.URL) && (signOutURL.MatchString(l.URL.Path) || signOutText.MatchString(l.Text)) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.URL.String(), nil)
			if err == nil {
				return req
			}
		}
	}
	for _, f := range forms {
		if f.Action == nil || !sameHost(f.Action, ex.Request.URL) ||
			(!signOutURL.MatchString(f.Action.Path) && !signOutText.MatchString(strings.Join(f.Labels, " "))) {
			continue
		}
		for _, p := range inject.FromForm(f, "sign-out") {
			if req, err := p.Build(ctx, p.Value, inject.Replace); err == nil {
				return req
			}
		}
		// A form of hidden fields and a button (BookStack's: its _token, and
		// "Logout"): sent with its own values, the token among them.
		vals := url.Values{}
		for _, fld := range f.Fields {
			if fld.Name != "" && (fld.Type == "hidden" || fld.Type == "submit") {
				vals.Set(fld.Name, fld.Value)
			}
		}
		if f.Method == http.MethodGet {
			u := *f.Action
			u.RawQuery = vals.Encode()
			if req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil); err == nil {
				return req
			}
			continue
		}
		if req, err := http.NewRequestWithContext(ctx, f.Method, f.Action.String(), strings.NewReader(vals.Encode())); err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			return req
		}
	}
	return nil
}

// tryDefaults tries the defaults on one sign-in form, and returns a
// finding for the first that signs in.
func tryDefaults(ctx context.Context, env *engine.Env, f facts.Form, b *signinBudget, skip map[string]bool) *finding.Finding {
	// A random account first: what a failed sign-in looks like, and proof
	// that this check can't take one for a sign-in here.
	ctl, err := defaultSignIn(ctx, env, f, inject.Token(12), "Yw!"+inject.Token(14))
	if err != nil {
		return nil
	}
	if ok, _ := defaultSignedIn(ctx, env, ctl); ok {
		env.Note("a random account seemed to sign in on " + f.Form.Action.String() + "; default credentials not tried there")
		return nil
	}
	var creds []credential
	product := productOf(ctl.page)
	for _, pc := range productCredentials {
		if pc.product == product {
			creds = append(creds, pc.creds...)
		}
	}
	creds = append(creds, genericCredentials...)
	seen := map[credential]bool{}
	for _, c := range creds {
		if seen[c] || skip[strings.ToLower(c.user)] || ctx.Err() != nil {
			continue
		}
		seen[c] = true
		// One guess per account in the scan, at most: user enumeration
		// needs the rest of the budget for its timing samples.
		if !b.takeAbove(c.user, minTimingSamples) {
			continue
		}
		a, err := defaultSignIn(ctx, env, f, c.user, c.pass)
		if err != nil || sameAs(a.ex, ctl.ex) {
			continue
		}
		ok, out := defaultSignedIn(ctx, env, a)
		if !ok {
			continue
		}
		signedOut := "no"
		if out != nil {
			// The session this check made, ended: the safety backstop
			// lets this sign-out through, and nothing else.
			out = out.WithContext(httpx.OwnSignOut(httpx.Unwatched(httpx.WithSession(ctx, &httpx.Session{Cookie: a.cookies}))))
			if ex, err := env.HTTP.Do(out); err == nil && ex.Response.StatusCode < 400 {
				signedOut = "yes"
			} else if err != nil {
				env.Note("signing out of the default account's session on " + out.URL.String() + " failed (" + err.Error() + ")")
			}
		}
		data := map[string]string{"username": c.user, "password": c.pass, "signed_out": signedOut}
		if product != "" && pairIn(c, product) {
			data["product"] = product
		}
		ev := a.ex.Evidence()
		ev.Data = data
		ev.Payload = c.user + " / " + c.pass
		return &finding.Finding{RuleID: ruleDefaultCreds, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: f.Form.Action.String(), Method: f.Form.Method, Parameter: c.user},
			Key:      f.Form.Action.Path, Evidence: ev}
	}
	return nil
}

// pairIn reports a credential among a product's defaults.
func pairIn(c credential, product string) bool {
	for _, pc := range productCredentials {
		if pc.product == product {
			for _, pcc := range pc.creds {
				if pcc == c {
					return true
				}
			}
		}
	}
	return false
}

// sameAs reports a sign-in that redirects where the random account's did
// (back to the form, with an error): failed, with no need to look further.
// Other answers are checked by defaultSignedIn.
func sameAs(a, b *httpx.Exchange) bool {
	return a.Response.StatusCode == b.Response.StatusCode &&
		stripQuery(a.Response.Header.Get("Location")) == stripQuery(b.Response.Header.Get("Location")) &&
		passwordInput.Match(a.Body) == passwordInput.Match(b.Body) && a.Response.StatusCode/100 == 3
}

func stripQuery(loc string) string {
	loc, _, _ = strings.Cut(loc, "?")
	return loc
}

// cookieJar keeps a session's cookies by name, later ones replacing
// earlier.
type cookieJar map[string]string

func (j cookieJar) add(cs []*http.Cookie) {
	now := time.Now()
	for _, c := range cs {
		if c.Value == "" || c.MaxAge < 0 || (!c.Expires.IsZero() && c.Expires.Before(now)) {
			delete(j, c.Name)
			continue
		}
		j[c.Name] = c.Value
	}
}

func (j cookieJar) header() string {
	var parts []string
	for _, k := range slices.Sorted(maps.Keys(j)) {
		parts = append(parts, k+"="+j[k])
	}
	return strings.Join(parts, "; ")
}
