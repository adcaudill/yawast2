// Package discovery contains checks that map the target's content and
// injection points.
package discovery

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
)

func init() { engine.Register(Crawl{}) }

const (
	// defaultMaxDepth bounds link depth from the target (seeds from
	// robots.txt and sitemaps start at depth 1).
	defaultMaxDepth = 5
	// crawlWorkers is how many pages are fetched at once; the client's
	// rate limit still applies.
	crawlWorkers = 8
	// maxQueryVariants bounds the URLs fetched per path that differ only in
	// their query string, so calendars, paging, and sort orders cannot
	// consume the page budget. Every variant's parameters still become
	// injection points.
	maxQueryVariants = 10
)

// avoidPattern matches links a crawler should not follow because visiting
// them changes session state.
var avoidPattern = regexp.MustCompile(`(?i)log-?out|sign-?out|log-?off`)

// staticExt are resources that will not contain links or forms.
var staticExt = regexp.MustCompile(`(?i)\.(png|jpe?g|gif|svg|ico|webp|css|woff2?|ttf|eot|pdf|zip|gz|mp[34]|webm)$`)

// Crawl performs a bounded, same-origin crawl from the target, publishing
// pages and injection points (query parameters and forms).
//
// Pages are fetched breadth-first, several at a time, and processed in queue
// order, so results do not depend on response timing. The page budget is
// MaxPages, or engine.Settings.MaxPages (--max-pages) when zero.
//
// Paths from robots.txt rules (facts.RobotsPaths, up to a quarter of
// MaxPages) and pages listed in sitemaps (facts.SitemapURLs: a sample spread
// across directories, up to half of MaxPages) seed the crawl, interleaved
// with the target's own links. Query parameters of every listed URL become
// injection points whether or not the page is fetched. robots.txt paths
// that turn out not to exist (4xx/5xx) are not kept as pages.
type Crawl struct {
	MaxPages int // 0: engine.Settings.MaxPages
	MaxDepth int // 0: defaultMaxDepth
}

func (Crawl) Meta() engine.Meta {
	return engine.Meta{
		ID:            "discovery.crawl",
		Name:          "Crawl",
		Description:   "Follows same-origin links from the target to collect pages, forms, and query parameters (--max-pages).",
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
	maxPages, maxDepth := c.MaxPages, c.MaxDepth
	if maxPages <= 0 {
		maxPages = env.Settings.MaxPages
	}
	if maxDepth <= 0 {
		maxDepth = defaultMaxDepth
	}

	visited := map[string]bool{normalize(env.Target): true}
	variants := map[string]int{}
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
			k := normalize(u)
			if visited[k] || depth+1 > maxDepth {
				continue
			}
			visited[k] = true
			if pk := pathKey(u); u.RawQuery != "" {
				if variants[pk] >= maxQueryVariants {
					continue
				}
				variants[pk]++
			}
			queue = append(queue, item{u: u, depth: depth + 1})
		}
	}

	enqueue(root, 0)
	queue = seed(env, queue, visited, points, maxPages)
	for len(queue) > 0 && len(pages) < maxPages {
		// Fetch the next batch concurrently, then process it in queue order.
		n := min(len(queue), maxPages-len(pages))
		batch := queue[:n]
		queue = queue[n:]
		results := fetchAll(ctx, env, batch)
		if err := ctx.Err(); err != nil {
			return err
		}
		for i, it := range batch {
			ex := results[i]
			if ex == nil {
				continue
			}
			if it.robots && ex.Response.StatusCode >= 400 {
				continue // a rule for content that is gone, or not ours to see
			}
			pages = append(pages, ex)
			if isHTML(ex) {
				enqueue(ex, it.depth)
			}
		}
	}
	if len(queue) > 0 {
		env.Note(fmt.Sprintf("crawl stopped at the page limit (%d); %d more URLs were found but not visited; "+
			"raise --max-pages to crawl more", maxPages, len(queue)))
	}

	engine.Append(env.KB, facts.Pages, pages...)
	engine.Append(env.KB, facts.Points, points.list...)
	engine.Append(env.KB, facts.Forms, forms...)
	env.Log.Debug("crawl complete", "pages", len(pages), "points", len(points.list))
	return nil
}

// fetchAll requests the batch's URLs with up to crawlWorkers in flight;
// failed requests leave nil.
func fetchAll(ctx context.Context, env *engine.Env, batch []item) []*httpx.Exchange {
	results := make([]*httpx.Exchange, len(batch))
	sem := make(chan struct{}, crawlWorkers)
	var wg sync.WaitGroup
	for i, it := range batch {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			ex, err := env.HTTP.Get(ctx, it.u.String())
			if err != nil {
				env.Log.Debug("crawl request failed", "url", it.u, "err", err)
				return
			}
			results[i] = ex
		}()
	}
	wg.Wait()
	return results
}

// pathKey identifies a URL without its query string.
func pathKey(u *url.URL) string {
	return strings.ToLower(u.Scheme+"://"+u.Host) + u.Path
}

// seed interleaves robots.txt paths and sampled sitemap URLs (as depth-1
// items) with the target's links already queued, and adds injection points
// from every listed URL.
func seed(env *engine.Env, queue []item, visited map[string]bool, points *pointSet, maxPages int) []item {
	usable := func(key engine.Key[[]*url.URL], source string) []*url.URL {
		var out []*url.URL
		for _, u := range engine.Slice(env.KB, key) {
			if !sameOrigin(env.Target, u) || avoidPattern.MatchString(u.Path) || staticExt.MatchString(u.Path) {
				continue
			}
			points.add(inject.FromURL(u, source)...)
			out = append(out, u)
		}
		return out
	}
	robots := usable(facts.RobotsPaths, "robots.txt")
	listed := usable(facts.SitemapURLs, "sitemap")
	items := func(urls []*url.URL, limit int, fromRobots bool) []item {
		var out []item
		for _, u := range urls {
			if len(out) >= limit {
				break
			}
			if k := normalize(u); !visited[k] {
				visited[k] = true
				out = append(out, item{u: u, depth: 1, robots: fromRobots})
			}
		}
		return out
	}
	lists := [][]item{
		queue,
		items(robots, max(1, maxPages/4), true),
		items(sampleSitemap(listed, max(1, maxPages/2)), len(listed), false),
	}
	var merged []item
	for i := 0; ; i++ {
		added := false
		for _, l := range lists {
			if i < len(l) {
				merged = append(merged, l[i])
				added = true
			}
		}
		if !added {
			return merged
		}
	}
}

type item struct {
	u      *url.URL
	depth  int
	robots bool // seeded from a robots.txt rule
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
