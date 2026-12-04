// Package discovery contains checks that map the target's content and
// injection points.
package discovery

import (
	"context"
	"net/url"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
)

func init() { engine.Register(Crawl{MaxPages: 50, MaxDepth: 3}) }

// avoidPattern matches links a crawler should not follow because visiting
// them changes session state.
var avoidPattern = regexp.MustCompile(`(?i)log-?out|sign-?out|log-?off`)

// staticExt are resources that will not contain links or forms.
var staticExt = regexp.MustCompile(`(?i)\.(png|jpe?g|gif|svg|ico|webp|css|woff2?|ttf|eot|pdf|zip|gz|mp[34]|webm)$`)

// Crawl performs a bounded, same-origin crawl from the target, publishing
// pages and injection points (query parameters and forms).
//
// Pages listed in sitemaps (facts.SitemapURLs) seed the crawl: a sample
// spread across directories, using up to half of MaxPages, is interleaved
// with the target's own links, and query parameters of every listed URL
// become injection points whether or not the page is fetched.
type Crawl struct {
	MaxPages int
	MaxDepth int
}

func (Crawl) Meta() engine.Meta {
	return engine.Meta{
		ID:            "discovery.crawl",
		Name:          "Crawl",
		Description:   "Follows same-origin links from the target to collect pages, forms, and query parameters.",
		Phase:         engine.PhaseDiscovery,
		Intrusiveness: engine.Passive,
		Tags:          []string{"discovery"},
	}
}

func (c Crawl) Run(ctx context.Context, env *engine.Env) error {
	root, ok := engine.Get(env.KB, facts.Root)
	if !ok {
		return nil // recon failed; nothing to crawl from
	}

	visited := map[string]bool{normalize(env.Target): true}
	pages := []*httpx.Exchange{root}
	points := newPointSet()
	var forms []facts.Form
	seenForms := map[string]bool{}

	var queue []item
	enqueue := func(from *httpx.Exchange, depth int) {
		base := from.Request.URL
		links, pageForms := htmlx.Parse(base, from.Body)
		if loc := from.Response.Header.Get("Location"); loc != "" {
			if u, err := base.Parse(loc); err == nil {
				links = append(links, u)
			}
		}
		for _, f := range pageForms {
			if !sameOrigin(env.Target, f.Action) {
				continue
			}
			points.add(inject.FromForm(f, "form@"+base.String())...)
			if k := formKey(f); !seenForms[k] {
				seenForms[k] = true
				forms = append(forms, facts.Form{Page: base, Form: f})
			}
		}
		for _, u := range links {
			if !sameOrigin(env.Target, u) || avoidPattern.MatchString(u.Path) || staticExt.MatchString(u.Path) {
				continue
			}
			points.add(inject.FromURL(u, "link@"+base.String())...)
			if k := normalize(u); !visited[k] && depth+1 <= c.MaxDepth {
				visited[k] = true
				queue = append(queue, item{u: u, depth: depth + 1})
			}
		}
	}

	enqueue(root, 0)
	queue = c.seed(env, queue, visited, points)
	for len(queue) > 0 && len(pages) < c.MaxPages {
		if err := ctx.Err(); err != nil {
			return err
		}
		it := queue[0]
		queue = queue[1:]
		ex, err := env.HTTP.Get(ctx, it.u.String())
		if err != nil {
			env.Log.Debug("crawl request failed", "url", it.u, "err", err)
			continue
		}
		pages = append(pages, ex)
		if isHTML(ex) {
			enqueue(ex, it.depth)
		}
	}

	engine.Append(env.KB, facts.Pages, pages...)
	engine.Append(env.KB, facts.Points, points.list...)
	engine.Append(env.KB, facts.Forms, forms...)
	env.Log.Debug("crawl complete", "pages", len(pages), "points", len(points.list))
	return nil
}

// seed interleaves sampled sitemap URLs (as depth-1 items) with the
// target's links already queued, and adds injection points from every
// sitemap URL.
func (c Crawl) seed(env *engine.Env, queue []item, visited map[string]bool, points *pointSet) []item {
	var usable []*url.URL
	for _, u := range engine.Slice(env.KB, facts.SitemapURLs) {
		if !sameOrigin(env.Target, u) || avoidPattern.MatchString(u.Path) || staticExt.MatchString(u.Path) {
			continue
		}
		points.add(inject.FromURL(u, "sitemap")...)
		usable = append(usable, u)
	}
	if len(usable) == 0 || c.MaxDepth < 1 {
		return queue
	}
	var seeds []item
	for _, u := range sampleSitemap(usable, max(1, c.MaxPages/2)) {
		if k := normalize(u); !visited[k] {
			visited[k] = true
			seeds = append(seeds, item{u: u, depth: 1})
		}
	}
	merged := make([]item, 0, len(queue)+len(seeds))
	for i := 0; i < max(len(queue), len(seeds)); i++ {
		if i < len(queue) {
			merged = append(merged, queue[i])
		}
		if i < len(seeds) {
			merged = append(merged, seeds[i])
		}
	}
	return merged
}

type item struct {
	u     *url.URL
	depth int
}

type pointSet struct {
	seen map[string]bool
	list []inject.Point
}

func newPointSet() *pointSet { return &pointSet{seen: map[string]bool{}} }

func (s *pointSet) add(pts ...inject.Point) {
	for _, p := range pts {
		if k := p.Key(); !s.seen[k] {
			s.seen[k] = true
			s.list = append(s.list, p)
		}
	}
}

func sameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

func normalize(u *url.URL) string {
	c := *u
	c.Fragment, c.RawFragment = "", ""
	if c.Path == "" {
		c.Path = "/"
	}
	return strings.ToLower(c.Scheme+"://"+c.Host) + c.Path + "?" + c.RawQuery
}

func isHTML(ex *httpx.Exchange) bool {
	ct := strings.ToLower(ex.Response.Header.Get("Content-Type"))
	return ct == "" || strings.Contains(ct, "html")
}

func formKey(f htmlx.Form) string {
	names := make([]string, 0, len(f.Fields))
	for _, fld := range f.Fields {
		names = append(names, fld.Name)
	}
	return f.Method + " " + f.Action.Scheme + "://" + f.Action.Host + f.Action.Path + " " + strings.Join(names, ",")
}
