package auth

import (
	"bytes"
	"context"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(AnonymousAccess{}) }

const ruleUnauthenticated = "auth.access.unauthenticated"

// maxAnonymousPages bounds the signed-in pages fetched again without the
// session.
const maxAnonymousPages = 150

// AnonymousAccess finds pages a signed-in scan reached that are served to
// a visitor without the session too, where they shouldn't be. Each page
// the signed-in crawl got is fetched again with the session (to learn
// what changes from load to load) and without any credentials. A page
// served without them is public, unless something says it's private:
//
//   - most pages beside it (three in four, two at least; not at the
//     site's root, where public and private pages mix) refuse a visitor
//     without the session (401 or 403, a redirect to sign in, the sign-in
//     form), and it serves the same page as signed in: an access check
//     forgotten on one route of an area (firm);
//   - it shows the scan's account, and serves the same page without the
//     session, navigation and all: the signed-in page, to anyone (firm;
//     for JSON, only where the account is an email address, as usernames
//     are often public).
//
// Only GET requests, the crawl's own; the sign-in page and pages that look
// like it are left out.
type AnonymousAccess struct{}

func (AnonymousAccess) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.anonymous-access",
		Name: "Signed-in pages served without the session",
		Description: "In a signed-in scan, fetches the pages the crawl reached again without any credentials, and " +
			"reports those served the same, where pages beside them refuse a visitor without the session or the page " +
			"shows the scan's account.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"access-control", "auth", "session"},
		Rules:         []string{ruleUnauthenticated},
	}
}

// anonPage is a signed-in page and how it answers without the session.
type anonPage struct {
	signed, again, anon *httpx.Exchange
	denied              bool   // refused without the session
	same                bool   // the same page without it
	area                string // the directory it's in
}

func (AnonymousAccess) Run(ctx context.Context, env *engine.Env) error {
	info, signedIn := engine.Get(env.KB, facts.Session)
	if !signedIn && !env.HTTP.HasSession() && env.HTTP.Cookie() == "" {
		return nil
	}
	account := ""
	if env.Settings.Login != nil && len(env.Settings.Login.User) >= 3 {
		account = env.Settings.Login.User
	}
	var pages []*anonPage
	for _, ex := range accountFirst(facts.SortedPages(env.KB), account) {
		if len(pages) >= maxAnonymousPages || ctx.Err() != nil {
			break
		}
		if ex.Request.Method != http.MethodGet || ex.Response.StatusCode < 200 || ex.Response.StatusCode >= 300 ||
			!pageOrJSON(ex) || signInPage(ex, info.LoginURL) || staticFile.MatchString(ex.Request.URL.Path) {
			continue
		}
		again, err := env.HTTP.Get(ctx, ex.Request.URL.String())
		if err != nil || again.Response.StatusCode != ex.Response.StatusCode {
			continue
		}
		req, err := http.NewRequestWithContext(httpx.Anonymous(ctx), http.MethodGet, ex.Request.URL.String(), nil)
		if err != nil {
			continue
		}
		anon, err := env.HTTP.Do(req)
		if err != nil {
			continue
		}
		p := &anonPage{signed: ex, again: again, anon: anon, area: area(ex.Request.URL)}
		p.denied = refused(anon, info.LoginURL)
		if !p.denied {
			cmp := inject.NewComparer(ex, again)
			p.same = cmp.Same(again, anon)
		}
		pages = append(pages, p)
	}
	// How each area treats a visitor without the session.
	deniedIn, servedIn := map[string]int{}, map[string]int{}
	for _, p := range pages {
		switch {
		case p.denied:
			deniedIn[p.area]++
		case p.same:
			servedIn[p.area]++
		}
	}
	reported := map[string]bool{}
	for _, p := range pages {
		if !p.same || reported[p.signed.Request.URL.Path] {
			continue
		}
		var why string
		conf := finding.ConfidenceFirm
		switch {
		case p.area != "/" && deniedIn[p.area] >= 2 && 3*servedIn[p.area] <= deniedIn[p.area]:
			why = strconv.Itoa(deniedIn[p.area]) + " other pages under " + p.area +
				" refuse a visitor without the session; this one serves the same page as signed in"
		case shows(p.anon, account):
			why = "the page shows the scan's account (" + account + ") and is served the same without the session"
		default:
			continue
		}
		reported[p.signed.Request.URL.Path] = true
		ev := p.anon.Evidence()
		ev.Label = "Without the session"
		ev.Data = map[string]string{"why": why, "status": strconv.Itoa(p.anon.Response.StatusCode), "area": p.area}
		if n := deniedIn[p.area]; n > 0 {
			ev.Data["denied_beside"] = strings.Join(deniedExamples(pages, p.area, 3), ", ")
		}
		ev.Related = append(ev.Related, p.again.Exchange("With the session"))
		env.Emit(finding.Finding{
			RuleID: ruleUnauthenticated, Confidence: conf,
			Location: finding.Location{URL: p.signed.Request.URL.String(), Method: http.MethodGet},
			Evidence: ev,
		})
	}
	return nil
}

// shows reports whether a response shows the account: anywhere in a page
// (the whole page matched the signed-in one, navigation and all), in JSON
// only an email address.
func shows(ex *httpx.Exchange, account string) bool {
	if account == "" || !bytes.Contains(bytes.ToLower(ex.Body), []byte(strings.ToLower(account))) {
		return false
	}
	if isJSON(ex) {
		_, err := mail.ParseAddress(account)
		return err == nil && strings.Contains(account, "@")
	}
	return true
}

// refused reports whether a response without the session turns the
// visitor away: 401 or 403, a redirect to sign in (or to the sign-in page),
// a 404 where the page was, or the sign-in form.
func refused(ex *httpx.Exchange, loginURL *url.URL) bool {
	st := ex.Response.StatusCode
	switch {
	case st == http.StatusUnauthorized || st == http.StatusForbidden || st == http.StatusNotFound:
		return true
	case st >= 300 && st < 400:
		loc := ex.Response.Header.Get("Location")
		u, err := ex.Request.URL.Parse(loc)
		if err != nil {
			return false
		}
		return signInPath.MatchString(u.Path) || (loginURL != nil && u.Path == loginURL.Path)
	}
	return signInPage(ex, loginURL)
}

// signInPath is a path that signs in.
var signInPath = regexp.MustCompile(`(?i)(?:^|[/_.-])(?:log-?in|sign-?in|auth(?:enticate)?|sso|cas|session/new|users/sign_in)(?:$|[/_.?-])`)

// signInPage reports whether a page is the sign-in page: --login-url (or
// the page the scan signed in at), or a page with a password input.
func signInPage(ex *httpx.Exchange, loginURL *url.URL) bool {
	if loginURL != nil && ex.Request.URL.Path == loginURL.Path {
		return true
	}
	if !htmlPage(ex) {
		return false
	}
	_, forms := htmlx.Parse(ex.Request.URL, ex.Body)
	for _, f := range forms {
		for _, fl := range f.Fields {
			if fl.Type == "password" {
				return true
			}
		}
	}
	return false
}

// area is the directory a page is in (/admin/users/5 is in /admin/users/;
// /admin is in /).
func area(u *url.URL) string {
	p := u.Path
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[:i+1]
	}
	return "/"
}

// deniedExamples lists up to n pages in area that refuse a visitor without
// the session.
func deniedExamples(pages []*anonPage, a string, n int) []string {
	var out []string
	for _, p := range pages {
		if p.denied && p.area == a {
			out = append(out, p.signed.Request.URL.Path)
		}
	}
	sort.Strings(out)
	if len(out) > n {
		out = out[:n]
	}
	return out
}

var staticFile = regexp.MustCompile(`(?i)\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|txt|xml)$`)

func htmlPage(ex *httpx.Exchange) bool {
	ct := strings.ToLower(ex.Response.Header.Get("Content-Type"))
	return ct == "" || strings.Contains(ct, "html")
}

func isJSON(ex *httpx.Exchange) bool {
	return strings.Contains(strings.ToLower(ex.Response.Header.Get("Content-Type")), "json")
}

func pageOrJSON(ex *httpx.Exchange) bool { return htmlPage(ex) || isJSON(ex) }
