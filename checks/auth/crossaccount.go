package auth

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/storing"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(CrossAccount{}) }

const ruleIDOR = "auth.access.idor"

// keyParam names a query parameter that signs a request in by itself: a
// feed's key (Redmine's /issues.atom?key=...), an API or access token.
var keyParam = regexp.MustCompile(`(?i)^(key|token|api_?key|access_?token|private_?token|feed_?token|auth_?token|rss_?token|secret)$`)

// keyValue is a value long and random enough to be a credential.
var keyValue = regexp.MustCompile(`^[A-Za-z0-9_\-.~+/=]{16,}$`)

// carriesKey reports whether a link carries a credential in its query: the
// page signs whoever follows it in as its owner, whatever the session
// (Redmine's feeds), so another account served it is no access flaw.
func carriesKey(u *url.URL) bool {
	for name, vals := range u.Query() {
		if keyParam.MatchString(name) {
			for _, v := range vals {
				if keyValue.MatchString(v) {
					return true
				}
			}
		}
	}
	return false
}

// Bounds: the pages compared between the accounts, the pages only the
// first account is shown that are fetched as the second, the pages crawled
// as each account besides the scan's, and the pairs of accounts compared.
const (
	maxCrossPages = 100
	maxCrossLinks = 40
	maxSidePages  = 150
	maxCrossPairs = 12
)

// CrossAccount finds pages one account reaches that belong to another
// (insecure direct object references, horizontal privilege escalation),
// and an administrator's pages a user or guest reaches (vertical), with
// two or more accounts. Each account's pages are tried as every other
// account with no more access (auth.Config.Pairs: peers both ways, lower
// roles on higher ones'). The scan's crawl gives the first account's
// pages; each other account that owns a pair is crawled for its own, by
// GET, following no link that looks like it changes something. For each
// pair, an owner A and a reader B:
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
// An account's role (admin, user, guest) says which pairs make sense: an
// administrator sees everyone's pages by design, so it is never a reader.
//
// Only GET requests, and no link that looks like it changes something.
type CrossAccount struct{}

func (CrossAccount) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.cross-account",
		Name: "One account's pages reachable by another",
		Description: "With two or more accounts (--login-user2, or the configuration's auth section, each with a role), finds " +
			"the pages the site shows only one account, and reports those another account with no more access is served the same.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"access-control", "auth", "browser"},
		Rules:         []string{ruleIDOR},
	}
}

func (CrossAccount) Run(ctx context.Context, env *engine.Env) error {
	pairs := env.Settings.Auth.Pairs()
	if len(pairs) == 0 {
		return nil
	}
	info, ok := engine.Get(env.KB, facts.Session)
	if !ok {
		return nil // signing in failed; auth.login says why
	}
	if len(pairs) > maxCrossPairs {
		env.Note(fmt.Sprintf("%d pairs of accounts to compare; the first %d were (the first account's pages first)", len(pairs), maxCrossPairs))
		pairs = pairs[:maxCrossPairs]
	}
	primary := env.Settings.Auth.Primary()
	sides := map[*auth.Account]*crossSide{primary: {acct: primary, pages: facts.SortedPages(env.KB)}}
	failed := map[*auth.Account]bool{}
	hits := &crossHits{}
	// side returns the account's session (signed in apart, so the scan's
	// stays as it is) and, as an owner, its pages.
	side := func(a *auth.Account, owner bool) *crossSide {
		if failed[a] {
			return nil
		}
		sd := sides[a]
		if sd == nil {
			in, problem := signInAccount(ctx, env, a, signInApart)
			if problem != "" {
				env.Note("signing in as " + a.Name + " failed (" + problem + "); its pairs weren't tested")
				failed[a] = true
				return nil
			}
			sd = &crossSide{acct: a, session: in.session, landing: in.landing}
			sides[a] = sd
		}
		if owner && sd.pages == nil && sd.session != nil {
			sd.pages = crawlAs(ctx, env, sd, info.LoginURL)
		}
		return sd
	}
	for _, p := range pairs {
		if ctx.Err() != nil {
			break
		}
		// The reader's pages too: a link they show anywhere isn't one the
		// site keeps from it.
		owner, reader := side(p.Owner, true), side(p.Reader, true)
		if owner == nil || reader == nil {
			continue
		}
		crossCheck(ctx, env, owner, reader, info.LoginURL, hits)
	}
	hits.emit(env)
	return nil
}

// crossSide is one account in the comparison: its session (nil: the
// scan's own), and the pages it was served (the scan's crawl, or
// crawlAs's).
type crossSide struct {
	acct    *auth.Account
	session *httpx.Session
	landing string
	pages   []*httpx.Exchange
}

// as returns ctx sending the side's session.
func (s *crossSide) as(ctx context.Context) context.Context {
	if s.session == nil {
		return ctx
	}
	return httpx.WithSession(ctx, s.session)
}

// crawlAs fetches, as the side's account, the pages it is shown: from the
// page signing in led to and the target, by GET, following the links and
// buttons the pages show on the target's host, but none that looks like
// it changes something or signs out (storing.NewLinks). Up to
// maxSidePages.
func crawlAs(ctx context.Context, env *engine.Env, sd *crossSide, loginURL *url.URL) []*httpx.Exchange {
	queue := []string{env.Target.String()}
	if sd.landing != "" {
		queue = append([]string{sd.landing}, queue...)
	}
	seen := map[string]bool{}
	var out []*httpx.Exchange
	for len(queue) > 0 && len(out) < maxSidePages && ctx.Err() == nil {
		raw := queue[0]
		queue = queue[1:]
		u, err := url.Parse(raw)
		if err != nil || seen[storing.WithoutTokens(u)] || !strings.EqualFold(u.Host, env.Target.Host) || staticFile.MatchString(u.Path) ||
			signInPath.MatchString(u.Path) {
			continue
		}
		seen[storing.WithoutTokens(u)] = true
		ex, err := env.HTTP.Get(sd.as(ctx), raw)
		if err != nil || ex.Response.StatusCode < 200 || ex.Response.StatusCode >= 300 || !htmlPage(ex) || signInPage(ex, loginURL) {
			continue
		}
		out = append(out, ex)
		for _, l := range storing.NewLinks(env, ex, nil) {
			queue = append(queue, l.String())
		}
	}
	return out
}

// viewParams are query parameters that choose how a page shows its
// records, not which.
var viewParams = map[string]bool{"page": true, "per_page": true, "perpage": true, "page_size": true, "pagesize": true,
	"limit": true, "offset": true, "sort": true, "sort_by": true, "sortby": true, "order": true, "order_by": true,
	"orderby": true, "direction": true, "dir": true, "columns": true, "view": true, "layout": true, "display": true}

// viewKey is a link without its view parameters: a key two accounts'
// links to one page share, however each was paging or sorting it.
func viewKey(u *url.URL) string {
	c := *u
	q := c.Query()
	for k := range q {
		if viewParams[strings.ToLower(k)] {
			q.Del(k)
		}
	}
	c.RawQuery = q.Encode()
	return "view " + storing.WithoutTokens(&c)
}

// profilePath is a member's profile page.
var profilePath = regexp.MustCompile(`(?i)/(?:user|users|u|profile|profiles|people|members?|author)/[^/?#]+/?(?:[?#]|$)`)

// crossCheck compares what the owner (A) and the reader (B) are shown and
// served.
func crossCheck(ctx context.Context, env *engine.Env, owner, reader *crossSide, loginURL *url.URL, hits *crossHits) {
	asA, asB := owner.as(ctx), reader.as(ctx)
	a, b := accountName(owner.acct), accountName(reader.acct)
	names := []string{a, b}

	// 1. What the site shows A and not B, on the same page and on any of
	// B's own (BookStack's "recently viewed", OpenProject's recent
	// projects: each account's history, of content both may read).
	var candidates []string
	seen := map[string]bool{}
	shownReader := map[string]bool{}
	for _, ex := range reader.pages {
		for _, l := range storing.NewLinks(env, ex, nil) {
			shownReader[storing.WithoutTokens(l)] = true
			shownReader[viewKey(l)] = true
		}
	}
	chrome := map[string]bool{}
	compared := 0
	for _, ex := range listsFirst(accountFirst(owner.pages, a)) {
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
			shownB[viewKey(l)] = true
		}
		for _, l := range storing.NewLinks(env, ex, nil) {
			k := storing.WithoutTokens(l)
			// The same page in another order or page size (OpenProject's
			// /boards?page=1&per_page=20, from A's remembered settings) is
			// one the site shows B too.
			if shownB[k] || shownB[viewKey(l)] || shownReader[k] || shownReader[viewKey(l)] || seen[k] || staticFile.MatchString(l.Path) ||
				signInPath.MatchString(l.Path) || carriesKey(l) {
				continue
			}
			seen[k] = true
			candidates = append(candidates, l.String())
			if len(candidates) >= maxCrossLinks {
				break
			}
		}
	}

	// The API's GET operations on the same kind of record, with the ids the
	// site shows only A (Kimai's /en/invoice/download/4, and its API's
	// /api/invoices/{id}): an API that checks less than its pages.
	via := map[string]string{}
	for _, c := range apiCandidates(env, candidates) {
		if !seen[c.url] {
			seen[c.url] = true
			candidates = append(candidates, c.url)
			via[c.url] = c.from
		}
	}

	// 2. Those, as A and as B.
	for _, u := range candidates {
		if ctx.Err() != nil {
			return
		}
		a1, err1 := env.HTTP.Get(asA, u)
		a2, err2 := env.HTTP.Get(asA, u)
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
		// A member's profile, shown to the site's other members (BookStack's
		// /user/<name>: a name, an avatar, what they wrote): not private,
		// unless it shows what is (the owner's email address).
		if profilePath.MatchString(u) {
			email := owner.acct.EmailOf()
			if email == "" && strings.Contains(owner.acct.User(), "@") {
				email = owner.acct.User() // signs in with its address
			}
			if email == "" || !bytes.Contains(bytes.ToLower(bex.Body), []byte(strings.ToLower(email))) {
				continue
			}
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
			"owner":       a,
			"reader":      b,
			"owner_role":  owner.acct.RoleName(),
			"reader_role": reader.acct.RoleName(),
			"why":         "the site links this page for " + a + " but not for " + b + ", and serves " + b + " the same page",
		}
		if owner.acct.Rank() > reader.acct.Rank() {
			ev.Data["escalation"] = "vertical"
			ev.Data["why"] = "the site links this page for " + a + " (" + owner.acct.RoleName() + ") but not for " + b + " (" +
				reader.acct.RoleName() + "), and serves " + b + " the same page"
		}
		if from := via[u]; from != "" {
			ev.Data["why"] = "the site links " + from + " for " + a + " but not for " + b + "; the API's operation on that record, " +
				"with its id, serves " + b + " the same as " + a
			ev.Data["shown_as"] = from
		}
		ev.Related = append(ev.Related, a1.Exchange("As the account whose page it is ("+a+")"))
		hits.add(u, b, reader.acct.RoleName(), ev)
	}
}

// crossHits gathers, across the pairs, each page another account reached:
// one finding a page, whatever the number of readers (one missing check),
// naming them all.
type crossHits struct {
	order []string
	byURL map[string]*crossHit
}

type crossHit struct {
	ev      finding.Evidence
	readers []string
}

func (h *crossHits) add(u, reader, role string, ev finding.Evidence) {
	if h.byURL == nil {
		h.byURL = map[string]*crossHit{}
	}
	hit := h.byURL[u]
	if hit == nil {
		hit = &crossHit{ev: ev}
		h.byURL[u] = hit
		h.order = append(h.order, u)
	} else if ev.Data["escalation"] == "vertical" && hit.ev.Data["escalation"] != "vertical" {
		hit.ev = ev // a lower role reaching it says more than a peer
	}
	hit.readers = append(hit.readers, reader+" ("+role+")")
}

func (h *crossHits) emit(env *engine.Env) {
	for _, u := range h.order {
		hit := h.byURL[u]
		ev := hit.ev
		if len(hit.readers) > 1 {
			ev.Data["readers"] = strings.Join(hit.readers, ", ")
		}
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

// apiCandidate is an API URL for a record the site shows only the first
// account, and the link it was shown as.
type apiCandidate struct{ url, from string }

// maxAPICandidates bounds the API URLs made from the first account's ids.
const maxAPICandidates = 20

// idSegment is a path segment that is a record's id: a number or a UUID.
var idSegment = regexp.MustCompile(`^(?:\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$`)

// apiCandidates fills the ids in links (pages the site shows only the
// first account) into the API's GET operations with a path parameter whose
// path names the same kind of record (the words before the id, singular:
// /en/invoice/download/4 and /api/invoices/{id}).
func apiCandidates(env *engine.Env, links []string) []apiCandidate {
	type record struct {
		id, from string
		kinds    map[string]bool
	}
	var records []record
	for _, raw := range links {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		segs := strings.Split(strings.Trim(u.Path, "/"), "/")
		for i, seg := range segs {
			if !idSegment.MatchString(seg) {
				continue
			}
			kinds := map[string]bool{}
			for _, w := range segs[:i] {
				kinds[singular(strings.ToLower(w))] = true
			}
			records = append(records, record{id: seg, from: u.Path, kinds: kinds})
		}
	}
	if len(records) == 0 {
		return nil
	}
	var out []apiCandidate
	seen := map[string]bool{}
	for _, p := range facts.InjectionPoints(env) {
		if p.Location != inject.LocPath || p.Method != http.MethodGet || !strings.HasPrefix(p.Source, "openapi@") {
			continue
		}
		segs := strings.Split(p.URL.EscapedPath(), "/")
		if p.Segment <= 1 || p.Segment >= len(segs) {
			continue
		}
		kind := singular(strings.ToLower(segs[p.Segment-1]))
		for _, r := range records {
			if !r.kinds[kind] || len(out) >= maxAPICandidates {
				continue
			}
			s := append([]string(nil), segs...)
			s[p.Segment] = url.PathEscape(r.id)
			c := *p.URL
			c.RawQuery = ""
			if pu, err := url.Parse(c.Scheme + "://" + c.Host + strings.Join(s, "/")); err == nil && !seen[pu.String()] {
				seen[pu.String()] = true
				out = append(out, apiCandidate{url: pu.String(), from: r.from})
			}
		}
	}
	return out
}

// singular is a word without its plural's s (invoices, invoice; entries,
// entry).
func singular(w string) string {
	switch {
	case strings.HasSuffix(w, "ies") && len(w) > 4:
		return strings.TrimSuffix(w, "ies") + "y"
	case strings.HasSuffix(w, "ses") || strings.HasSuffix(w, "xes"):
		return strings.TrimSuffix(w, "es")
	case strings.HasSuffix(w, "s") && !strings.HasSuffix(w, "ss") && len(w) > 3:
		return strings.TrimSuffix(w, "s")
	}
	return w
}

// listsFirst orders pages by how many records they link to (links whose
// path holds an id: /invoice/edit/10): the lists a site shows each account
// its own records in (Kimai's invoice archive, among 500 pages) first.
func listsFirst(pages []*httpx.Exchange) []*httpx.Exchange {
	score := map[*httpx.Exchange]int{}
	for _, ex := range pages {
		if !htmlPage(ex) {
			continue
		}
		links, _ := htmlx.Parse(ex.Request.URL, ex.Body)
		for _, l := range links {
			for _, seg := range strings.Split(l.Path, "/") {
				if idSegment.MatchString(seg) {
					score[ex]++
					break
				}
			}
		}
	}
	out := append([]*httpx.Exchange(nil), pages...)
	sort.SliceStable(out, func(i, j int) bool { return score[out[i]] > score[out[j]] })
	return out
}

// accountName is what pages show of an account, to tell its chrome: its
// user name, or (credentials sent as given) the name it was given.
func accountName(a *auth.Account) string {
	if u := a.User(); u != "" {
		return u
	}
	return a.Name
}
