package storing

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
)

// Visit is a page fetched again after submissions: Parent is the page
// whose new link or button led to it ("" for a page the crawl knew), and
// ParentLinks the parent's links (without tokens) when it was fetched:
// after another submission, its links not among them are what that
// submission made.
type Visit struct {
	URL, Parent string
	Viewer      *Viewer // who fetched it (nil: the scan's own session)
	Ex          *httpx.Exchange
	ParentLinks map[string]bool
}

// View is the page visited, as who visited it.
func (v Visit) View() View { return View{URL: v.URL, Viewer: v.Viewer} }

// RevisitOptions bound and filter what Revisit fetches.
type RevisitOptions struct {
	// MaxKnown bounds the pages the crawl knew (and the submissions led
	// to); MaxNew the pages new since the crawl, found on them, so a large
	// site's known pages don't crowd out the pages the submissions made.
	MaxKnown, MaxNew int
	// Accept says which responses are visited (IsHTML when nil).
	Accept func(*httpx.Exchange) bool
	// Skip are values whose URLs aren't fetched: a URL holding one (the
	// submission's own, a link back to it) would show it reflected, not
	// stored.
	Skip []string
	// Pages are fetched after what the submissions led to, before the
	// crawled pages (the forms' own pages).
	Pages []*url.URL
	// Viewer fetches as another account, starting from the pages it's
	// shown in place of the crawl's.
	Viewer *Viewer
	// Only leaves the crawled pages out: Pages, what the submissions led
	// to, and the new links on both (where Map says a value is shown).
	Only bool
}

// Revisit fetches the pages that could show (or use) what was submitted,
// and calls visit with each, error responses included (a page that now
// fails is what a stored value may have done): what the submissions led to first (a comment
// list after posting) and the links on them; then opts.Pages; then the
// crawled pages, one URL per path before the same page's other queries
// (sort orders, alphabet filters render the same data); and the links on
// each page that it didn't have when the crawl saw it, which are what the
// submissions made. Links that look destructive aren't followed.
func Revisit(ctx context.Context, env *engine.Env, followUps []*httpx.Exchange, opts RevisitOptions, visit func(Visit)) {
	accept := opts.Accept
	if accept == nil {
		accept = IsHTML
	}
	var urls []string
	seen := map[string]bool{}
	parentOf := map[string]string{}
	from := ""
	newCount := 0
	add := func(u *url.URL) {
		// Not a link that changes the site: the pages a submission led to
		// list actions (wp-admin's plugin list, its Deactivate links).
		if u == nil || !strings.EqualFold(u.Host, env.Target.Host) ||
			(!env.Settings.Destructive && inject.HazardOf(http.MethodGet, u, inject.Signals{}).Found()) {
			return
		}
		if from == "" && len(urls)-newCount >= opts.MaxKnown {
			return
		}
		if from != "" && newCount >= opts.MaxNew {
			return
		}
		c := *u
		c.Fragment = ""
		k := c.String()
		for _, s := range opts.Skip {
			if s != "" && strings.Contains(k, s) {
				return
			}
		}
		if !seen[k] {
			seen[k] = true
			urls = append(urls, k)
			if from != "" {
				parentOf[k] = from
				newCount++
			}
		}
	}
	for _, ex := range followUps {
		if ex.Response.StatusCode < 300 {
			add(ex.Request.URL)
		}
		links, _ := htmlx.ParseLinks(ex.Request.URL, ex.Body)
		for _, l := range links {
			if l.Anchor {
				add(l.URL)
			}
		}
	}
	for _, u := range opts.Pages {
		add(u)
	}
	crawled := map[string]bool{}
	linksAt := map[string]map[string]bool{} // each fetched page's links, without tokens
	before := map[string]*httpx.Exchange{}  // each page as the crawl saw it
	var variants []*url.URL
	firstOf := map[string]bool{}
	known := facts.SortedPages(env.KB)
	if opts.Viewer != nil {
		known = opts.Viewer.Pages
	}
	for _, ex := range known {
		crawled[ex.Request.URL.String()] = true
		before[ex.Request.URL.String()] = ex
		if opts.Only || ex.Request.Method != http.MethodGet || ex.Response.StatusCode >= 400 || !accept(ex) {
			continue
		}
		if p := ex.Request.URL.Path; !firstOf[p] {
			firstOf[p] = true
			add(ex.Request.URL)
		} else {
			variants = append(variants, ex.Request.URL)
		}
	}
	for _, u := range variants {
		add(u)
	}
	for i := 0; i < len(urls); i++ {
		if ctx.Err() != nil {
			return
		}
		u := urls[i]
		ex, err := get(ctx, env, opts.Viewer, u)
		if err != nil || !accept(ex) {
			continue
		}
		// Links the crawl didn't see are pages the submissions made (a new
		// comment's own page); so are buttons with nothing to fill in
		// (MantisBT's Edit beside each saved filter), fetched with GET and
		// their hidden fields, unless they look destructive (its Delete).
		// New links: those the page didn't have when the crawl saw it
		// (pagination and sort orders the crawl skipped were there all
		// along); on a page the crawl didn't see, those it didn't follow.
		if ex.Response.StatusCode < 400 {
			here := map[string]bool{}
			for _, l := range NewLinks(env, ex, nil) {
				here[WithoutTokens(l)] = true
			}
			linksAt[u] = here
			from = u
			var old map[string]bool
			if b := before[u]; b != nil {
				old = map[string]bool{}
				for _, ol := range NewLinks(env, b, nil) {
					old[WithoutTokens(ol)] = true
				}
			}
			for _, nu := range NewLinks(env, ex, crawled) {
				if old == nil || !old[WithoutTokens(nu)] {
					add(nu)
				}
			}
			from = ""
		}
		visit(Visit{URL: u, Viewer: opts.Viewer, Parent: parentOf[u], Ex: ex, ParentLinks: linksAt[parentOf[u]]})
	}
}

// NewLinks are the links and buttons on page that the crawl didn't see
// (all of them, when crawled is nil): pages the submissions made (a new
// comment's own page; MantisBT's Edit beside each saved filter, a button
// fetched with GET and its hidden fields), unless they look destructive
// (its Delete).
func NewLinks(env *engine.Env, page *httpx.Exchange, crawled map[string]bool) []*url.URL {
	var out []*url.URL
	links, forms := htmlx.ParseLinks(page.Request.URL, page.Body)
	for _, l := range links {
		if l.Anchor && !crawled[l.URL.String()] && strings.EqualFold(l.URL.Host, env.Target.Host) && follow(l) {
			out = append(out, l.URL)
		}
	}
	for _, f := range forms {
		if u := buttonURL(f); u != nil && !crawled[u.String()] && strings.EqualFold(u.Host, env.Target.Host) &&
			!inject.FormHazard(f).Found() {
			out = append(out, u)
		}
	}
	return out
}

// tokenParam is a query parameter that changes with every page load (a
// form's security token), and isn't part of what a link points to.
var tokenParam = regexp.MustCompile(`(?i)token|csrf|xsrf|nonce|^_t$|^ts$|timestamp`)

// WithoutTokens is u without its token parameters, for comparing links
// across page loads.
func WithoutTokens(u *url.URL) string {
	q := u.Query()
	for k := range q {
		if tokenParam.MatchString(k) {
			q.Del(k)
		}
	}
	c := *u
	c.RawQuery = q.Encode()
	return c.String()
}

// buttonURL is a form with nothing to fill in (hidden fields and
// buttons) as a GET of its action with its hidden fields, or nil.
func buttonURL(f htmlx.Form) *url.URL {
	if f.Action == nil {
		return nil
	}
	q := url.Values{}
	for _, fl := range f.Fields {
		switch fl.Type {
		case "hidden":
			q.Set(fl.Name, fl.Value)
		case "submit", "button", "image":
		default:
			return nil
		}
	}
	u := *f.Action
	if len(q) > 0 {
		u.RawQuery = q.Encode()
	}
	return &u
}

// follow reports whether a new link may be fetched: not one that looks
// destructive (deleting, signing out).
func follow(l htmlx.Link) bool {
	h := inject.HazardOf(http.MethodGet, l.URL, inject.Signals{Labels: []string{l.Text}, Confirms: l.Confirms})
	return !h.Found()
}
