package discovery

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/sitemap"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Sitemap{}) }

const ruleSitemap = "http.files.sitemap"

// Limits on sitemap processing. Large sites split sitemaps into many files
// of up to 50,000 URLs; the crawler needs a sample, not the whole site.
const (
	maxSitemapFetches = 20   // sitemap files requested, indexes included
	maxSitemapDepth   = 2    // index -> index -> url set
	maxSitemapURLs    = 5000 // page URLs kept for the crawler
	maxRobotsPaths    = 100  // robots.txt rule paths kept for the crawler
)

// wellKnownSitemaps are checked when robots.txt does not declare them.
var wellKnownSitemaps = []string{"/sitemap.xml", "/sitemap_index.xml"}

// Sitemap reads robots.txt and the target's sitemaps, and publishes what
// they point at for the crawler: the paths of robots.txt Allow and Disallow
// rules (often unlinked admin, staging, or backup areas), and the in-scope
// page URLs of sitemaps, found from robots.txt Sitemap directives and
// well-known locations, following sitemap indexes. Each sitemap found at the
// top level is reported as informational.
//
// Only sitemaps on the target's origin are fetched; sitemaps and page URLs
// on other hosts are counted but never requested.
type Sitemap struct{}

func (Sitemap) Meta() engine.Meta {
	return engine.Meta{
		ID:   "discovery.sitemap",
		Name: "robots.txt and sitemaps",
		Description: "Reads robots.txt rules and sitemaps declared in robots.txt or at well-known paths (XML, sitemap " +
			"indexes, gzip, and text), and seeds the crawler with the paths and pages they list.",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Passive,
		Tags:          []string{"discovery"},
		Rules:         []string{ruleSitemap},
	}
}

type sitemapRun struct {
	env      *engine.Env
	fetches  int
	fetched  map[string]bool
	pages    []*url.URL
	seenPage map[string]bool
	offScope int
}

// tally is what one top-level sitemap led to, including its children.
type tally struct {
	pages, children, offScope int
	truncated                 bool
}

func (Sitemap) Run(ctx context.Context, env *engine.Env) error {
	r := &sitemapRun{env: env, fetched: map[string]bool{}, seenPage: map[string]bool{}}
	origin := &url.URL{Scheme: env.Target.Scheme, Host: env.Target.Host}

	type candidate struct{ url, source string }
	var cands []candidate
	var offOrigin []string
	robotsURL := origin.ResolveReference(&url.URL{Path: "/robots.txt"})
	if ex, err := env.HTTP.Get(ctx, robotsURL.String()); err == nil && ex.Response.StatusCode == http.StatusOK && !isHTML(ex) {
		paths := sitemap.RobotsPaths(robotsURL, ex.Body)
		engine.Append(env.KB, facts.RobotsPaths, paths[:min(len(paths), maxRobotsPaths)]...)
		env.Log.Debug("robots.txt read", "rule_paths", len(paths))
		for _, s := range sitemap.RobotsSitemaps(robotsURL, ex.Body) {
			if u, err := url.Parse(s); err == nil && sameOrigin(env.Target, u) {
				cands = append(cands, candidate{s, "robots.txt"})
			} else {
				offOrigin = append(offOrigin, s)
			}
		}
	}
	for _, p := range wellKnownSitemaps {
		cands = append(cands, candidate{origin.ResolveReference(&url.URL{Path: p}).String(), "well-known path"})
	}
	if len(offOrigin) > 0 {
		env.Log.Info("robots.txt declares sitemaps on other hosts; not fetched", "sitemaps", offOrigin)
	}

	for _, c := range cands {
		if err := ctx.Err(); err != nil {
			return err
		}
		if r.fetched[c.url] {
			continue // declared in robots.txt and at a well-known path, or a child of an earlier index
		}
		ex, doc := r.fetch(ctx, c.url)
		if doc == nil {
			continue
		}
		var t tally
		r.walk(ctx, doc, 0, &t)
		data := map[string]string{
			"source":     c.source,
			"format":     string(doc.Kind),
			"page_urls":  strconv.Itoa(t.pages),
			"in_scope":   strconv.Itoa(t.pages - t.offScope),
			"truncated":  strconv.FormatBool(t.truncated),
			"compressed": strconv.FormatBool(len(ex.Body) >= 2 && ex.Body[0] == 0x1f && ex.Body[1] == 0x8b),
		}
		if doc.Kind == sitemap.Index {
			data["child_sitemaps"] = strconv.Itoa(t.children)
		}
		ev := ex.Evidence()
		if data["compressed"] == "true" {
			ev.Response.Body = "" // binary; the counts above describe it
		}
		ev.Data = data
		env.Emit(finding.Finding{
			RuleID:     ruleSitemap,
			Confidence: finding.ConfidenceCertain,
			Location:   finding.Location{URL: c.url, Method: http.MethodGet},
			Key:        ex.Request.URL.Path,
			Evidence:   ev,
		})
	}

	engine.Append(env.KB, facts.SitemapURLs, r.pages...)
	env.Log.Debug("sitemaps read", "files", r.fetches, "pages", len(r.pages), "off_scope", r.offScope)
	return nil
}

// fetch requests a sitemap and parses it; nil means it is missing or not a
// sitemap (such as an HTML page served for every path).
func (r *sitemapRun) fetch(ctx context.Context, u string) (*httpx.Exchange, *sitemap.Doc) {
	if r.fetched[u] || r.fetches >= maxSitemapFetches {
		return nil, nil
	}
	r.fetched[u] = true
	r.fetches++
	ex, err := r.env.HTTP.Get(ctx, u)
	if err != nil {
		r.env.Log.Debug("sitemap request failed", "url", u, "err", err)
		return nil, nil
	}
	if ex.Response.StatusCode != http.StatusOK {
		return nil, nil
	}
	doc, err := sitemap.Parse(ex.Body)
	if err != nil {
		return nil, nil
	}
	if ex.Truncated {
		doc.Truncated = true
	}
	return ex, doc
}

// walk records a sitemap's page URLs, following indexes to their children.
func (r *sitemapRun) walk(ctx context.Context, doc *sitemap.Doc, depth int, t *tally) {
	t.truncated = t.truncated || doc.Truncated
	if doc.Kind != sitemap.Index {
		for _, s := range doc.URLs {
			t.pages++
			u, err := url.Parse(s)
			if err != nil || !sameOrigin(r.env.Target, u) {
				t.offScope++
				r.offScope++
				continue
			}
			if k := normalize(u); !r.seenPage[k] && len(r.pages) < maxSitemapURLs {
				r.seenPage[k] = true
				r.pages = append(r.pages, u)
			}
		}
		return
	}
	for _, s := range doc.URLs {
		if ctx.Err() != nil || depth+1 > maxSitemapDepth {
			return
		}
		t.children++
		u, err := url.Parse(s)
		if err != nil || !sameOrigin(r.env.Target, u) {
			continue // never fetch other hosts
		}
		if _, child := r.fetch(ctx, s); child != nil {
			r.walk(ctx, child, depth+1, t)
		} else if r.fetches >= maxSitemapFetches {
			t.truncated = true
		}
	}
}

// sampleSitemap picks up to n URLs for the crawler, spread across
// directories: sitemaps of large sites are dominated by one template (blog
// posts, products), and a crawl budget spent on 50 of them finds less than
// one page from each part of the site.
func sampleSitemap(urls []*url.URL, n int) []*url.URL {
	var order []string
	groups := map[string][]*url.URL{}
	for _, u := range urls {
		dir := u.Path
		if i := strings.LastIndexByte(dir, '/'); i >= 0 {
			dir = dir[:i+1]
		}
		if _, ok := groups[dir]; !ok {
			order = append(order, dir)
		}
		groups[dir] = append(groups[dir], u)
	}
	var out []*url.URL
	for i := 0; len(out) < n; i++ {
		added := false
		for _, d := range order {
			if i < len(groups[d]) && len(out) < n {
				out = append(out, groups[d][i])
				added = true
			}
		}
		if !added {
			break
		}
	}
	return out
}
