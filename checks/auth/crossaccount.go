package auth

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/storing"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(CrossAccount{}) }

const ruleIDOR = "auth.access.idor"

// Bounds: the pages compared between the accounts, and the pages only the
// first account is shown that are fetched as the second.
const (
	maxCrossPages = 60
	maxCrossLinks = 40
)

// CrossAccount finds pages one account reaches that belong to another
// (insecure direct object references, horizontal privilege escalation),
// with a second account (--login-user2) signed in alongside the scan's:
//
//  1. Each page the scan's crawl (as the first account, A) got is fetched
//     as the second (B), and the links each is shown are compared. A link
//     the site shows A but not B on the same page (A's order in A's order
//     list) is something the site itself treats as A's.
//  2. Each of those is fetched as A, twice (to learn what changes from
//     load to load), and as B. B served the same page (each account's own
//     name aside) reads what's A's: firm. Where a visitor without any
//     session is served it too, it isn't reported here (it's public, or
//     auth.anonymous-access's).
//
// The second account must be one that shouldn't see the first's pages: a
// peer, or one with less access. An administrator as the second account
// sees everyone's pages by design, and every one would be reported.
//
// Only GET requests, and no link that looks like it changes something.
type CrossAccount struct{}

func (CrossAccount) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.cross-account",
		Name: "One account's pages reachable by another",
		Description: "With a second account (--login-user2), finds the pages the site shows only the scan's account, " +
			"and reports those the second account is served the same. Needs --login-user and --login-user2.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"access-control", "auth", "browser"},
		Rules:         []string{ruleIDOR},
	}
}

func (CrossAccount) Run(ctx context.Context, env *engine.Env) error {
	la, lb := env.Settings.Login, env.Settings.Login2
	if la == nil || lb == nil {
		return nil
	}
	info, ok := engine.Get(env.KB, facts.Session)
	if !ok {
		return nil // signing in failed; auth.login says why
	}
	pool, done := env.Browser()
	defer done()
	if !pool.Available() {
		env.Note("signing in as --login-user2 needs a browser; not tested")
		return nil
	}
	tab, err := pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		env.Note("the headless browser could not start (" + err.Error() + ")")
		return nil
	}
	in, problem := signInWith(ctx, env, tab, lb.User, lb.Password, false)
	tab.Close()
	if problem != "" {
		env.Note("signing in as --login-user2 failed (" + problem + "); not tested")
		return nil
	}
	crossCheck(ctx, env, in.session, la.User, lb.User, info.LoginURL)
	return nil
}

// crossCheck compares what the scan's account (a) and the second account
// (b, signed in as session) are shown and served.
func crossCheck(ctx context.Context, env *engine.Env, session *httpx.Session, a, b string, loginURL *url.URL) {
	asB := httpx.WithSession(ctx, session)
	names := []string{a, b}

	// 1. What the site shows A and not B.
	var candidates []string
	seen := map[string]bool{}
	chrome := map[string]bool{}
	compared := 0
	for _, ex := range accountFirst(facts.SortedPages(env.KB), a) {
		if compared >= maxCrossPages || len(candidates) >= maxCrossLinks || ctx.Err() != nil {
			break
		}
		if ex.Request.Method != http.MethodGet || ex.Response.StatusCode < 200 || ex.Response.StatusCode >= 300 ||
			!htmlPage(ex) || signInPage(ex, loginURL) || staticFile.MatchString(ex.Request.URL.Path) {
			continue
		}
		bex, err := env.HTTP.Get(asB, ex.Request.URL.String())
		if err != nil || bex.Response.StatusCode < 200 || bex.Response.StatusCode >= 300 {
			continue
		}
		// The same page, each account's way: most of it shared. A page that
		// turns B away with a 200 ("unauthorised") isn't: its links aren't
		// what the site shows A and not B, and its differences aren't
		// chrome.
		if !samePageForBoth(ex.Body, bex.Body, names) {
			continue
		}
		compared++
		// What differs between the accounts' views of the same page is
		// each account's chrome (its name, a menu of what it may do).
		for seg := range segmentDiff(ex.Body, bex.Body, names) {
			chrome[seg] = true
		}
		shownB := map[string]bool{}
		for _, l := range storing.NewLinks(env, bex, nil) {
			shownB[storing.WithoutTokens(l)] = true
		}
		for _, l := range storing.NewLinks(env, ex, nil) {
			k := storing.WithoutTokens(l)
			if shownB[k] || seen[k] || staticFile.MatchString(l.Path) || signInPath.MatchString(l.Path) {
				continue
			}
			seen[k] = true
			candidates = append(candidates, l.String())
			if len(candidates) >= maxCrossLinks {
				break
			}
		}
	}

	// 2. Those, as A and as B.
	for _, u := range candidates {
		if ctx.Err() != nil {
			return
		}
		a1, err1 := env.HTTP.Get(ctx, u)
		a2, err2 := env.HTTP.Get(ctx, u)
		if err1 != nil || err2 != nil || a1.Response.StatusCode < 200 || a1.Response.StatusCode >= 300 {
			continue
		}
		bex, err := env.HTTP.Get(asB, u)
		if err != nil || bex.Response.StatusCode != a1.Response.StatusCode {
			continue
		}
		a1c, a2c, bc := withoutChrome(a1, chrome), withoutChrome(a2, chrome), withoutChrome(bex, chrome)
		cmp := inject.NewComparer(a1c, a2c, names...)
		if !cmp.Same(a1c, a2c) || !cmp.Same(a1c, bc) {
			continue
		}
		// Public, or open to anyone without a session: not this rule's.
		req, err := http.NewRequestWithContext(httpx.Anonymous(ctx), http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		if anon, err := env.HTTP.Do(req); err == nil && cmp.Same(a1c, withoutChrome(anon, chrome)) {
			continue
		}
		ev := bex.Evidence()
		ev.Label = "As the second account (" + b + ")"
		ev.Data = map[string]string{
			"owner":  a,
			"reader": b,
			"why":    "the site links this page for " + a + " but not for " + b + ", and serves " + b + " the same page",
		}
		ev.Related = append(ev.Related, a1.Exchange("As the scan's account ("+a+")"))
		env.Emit(finding.Finding{
			RuleID: ruleIDOR, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: u, Method: http.MethodGet},
			Evidence: ev,
		})
	}
}

// accountFirst orders pages that show the account (a member's own pages,
// whose links differ between accounts) before the others.
func accountFirst(pages []*httpx.Exchange, account string) []*httpx.Exchange {
	if account == "" {
		return pages
	}
	var shown, rest []*httpx.Exchange
	for _, ex := range pages {
		if bytes.Contains(ex.Body, []byte(account)) {
			shown = append(shown, ex)
		} else {
			rest = append(rest, ex)
		}
	}
	return append(shown, rest...)
}

// segments splits a body as the comparer does (lines and tag ends),
// leaving out closing tags: they say nothing of a page's content, and an
// account's extra menu item (its own <li>) would otherwise leave one more
// </li behind, which both accounts' pages have.
func segments(body []byte) []string {
	var out []string
	for _, seg := range strings.FieldsFunc(string(body), func(r rune) bool { return r == '\n' || r == '>' }) {
		if seg = strings.TrimSpace(seg); seg != "" && !strings.HasPrefix(seg, "</") {
			out = append(out, seg)
		}
	}
	return out
}

// segmentDiff returns the segments one body has and the other doesn't,
// after the accounts' names are taken out.
func segmentDiff(a, b []byte, names []string) map[string]bool {
	norm := func(body []byte) map[string]bool {
		s := string(body)
		for _, n := range names {
			if n != "" {
				s = strings.ReplaceAll(s, n, "")
			}
		}
		out := map[string]bool{}
		for _, seg := range segments([]byte(s)) {
			out[seg] = true
		}
		return out
	}
	sa, sb := norm(a), norm(b)
	diff := map[string]bool{}
	for seg := range sa {
		if !sb[seg] {
			diff[seg] = true
		}
	}
	for seg := range sb {
		if !sa[seg] {
			diff[seg] = true
		}
	}
	return diff
}

// withoutChrome is ex with the chrome's segments left out of its body.
func withoutChrome(ex *httpx.Exchange, chrome map[string]bool) *httpx.Exchange {
	if len(chrome) == 0 {
		return ex
	}
	var kept []string
	for _, seg := range segments(ex.Body) {
		if !chrome[seg] {
			kept = append(kept, seg)
		}
	}
	c := *ex
	c.Body = []byte(strings.Join(kept, "\n"))
	return &c
}

// minShared is how much of a page two accounts' views must share to be
// the same page, each account's way.
const minShared = 0.7

// samePageForBoth reports whether two accounts' views of a page share most
// of their segments (names aside).
func samePageForBoth(a, b []byte, names []string) bool {
	diff := segmentDiff(a, b, names)
	sa, sb := segments(a), segments(b)
	total := max(len(sa), len(sb))
	if total == 0 {
		return false
	}
	return 1-float64(len(diff))/float64(len(sa)+len(sb)) >= minShared && float64(min(len(sa), len(sb)))/float64(total) >= minShared
}
