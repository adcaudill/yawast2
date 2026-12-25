// Package discovery contains checks that map the target's content and
// injection points.
package discovery

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Crawl{}) }

const (
	// defaultMaxDepth bounds link depth from the target (seeds from
	// robots.txt and sitemaps start at depth 1).
	defaultMaxDepth = 5
	// crawlWorkers is how many pages are fetched at once; the client's
	// rate limit still applies.
	crawlWorkers = 8
	// crawlBatch is how many are fetched before the pages they link to are
	// weighed against those waiting.
	crawlBatch = 4 * crawlWorkers
	// maxQueryVariants bounds the URLs fetched per path that differ only in
	// their query string, so calendars, paging, and sort orders cannot
	// consume the page budget. Every variant's parameters still become
	// injection points.
	maxQueryVariants = 10
)

// staticExt are resources that will not contain links or forms.
var staticExt = regexp.MustCompile(`(?i)\.(png|jpe?g|gif|svg|ico|webp|bmp|tiff?|css|woff2?|ttf|otf|eot|pdf|` +
	`zip|gz|gzip|tgz|tar|bz2|xz|7z|rar|exe|msi|dmg|pkg|deb|rpm|iso|img|apk|jar|war|bin|mp[34]|m4[av]|mov|avi|mkv|webm|wav|ogg|flac)$`)

// Crawl performs a bounded, same-origin crawl from the target, publishing
// pages and injection points (query parameters and forms).
//
// Pages are fetched breadth-first, several at a time, and processed in queue
// order, so results do not depend on response timing. The page budget is
// MaxPages, or engine.Settings.MaxPages (--max-pages) when zero.
//
// Paths from robots.txt rules (facts.RobotsPaths, up to a quarter of
// MaxPages), pages listed in sitemaps (facts.SitemapURLs: a sample spread
// across directories, up to half of MaxPages), and wordlist hits
// (facts.WordlistHits, up to a quarter of MaxPages), and names listed in
// .DS_Store files (facts.DSStoreURLs, up to a quarter) seed the crawl,
// interleaved with the target's own links. The crawl publishes the paths
// linked from pages reachable by following links from the target
// (facts.LinkedPaths), whether or not it fetched them. Query parameters of every listed URL become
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
		Observes:      []string{"crawl", "injection.points"},
	}
}

func (c Crawl) Run(ctx context.Context, env *engine.Env) error {
	root, ok := engine.Get(env.KB, facts.Root)
	if !ok {
		return nil // recon failed; nothing to crawl from
	}
	if _, signedIn := engine.Get(env.KB, facts.Session); signedIn {
		// recon.root may have fetched the page before the sign-in finished:
		// crawl from what the account sees.
		if ex, err := env.HTTP.Get(ctx, env.Target.String()); err == nil {
			root = ex
		}
	}
	maxPages, maxDepth := c.MaxPages, c.MaxDepth
	if maxPages <= 0 {
		maxPages = env.Settings.MaxPages
	}
	if maxDepth <= 0 {
		maxDepth = defaultMaxDepth
	}

	visited := map[string]bool{normalize(env.Target): true}
	linked := map[string]bool{}
	variants := map[string]int{}
	pages := []*httpx.Exchange{root}
	points := newPointSet(env)
	var forms []facts.Form
	seenForms := map[string]bool{}

	var queue []item
	// seeded marks pages reached only through a seed (robots.txt, sitemap,
	// wordlist) rather than by following links from the target; their links
	// do not count as linked from the site.
	enqueue := func(from *httpx.Exchange, depth int, seeded bool) {
		base := from.Request.URL
		links, pageForms := htmlx.ParseLinks(base, from.Body)
		if loc := from.Response.Header.Get("Location"); loc != "" {
			if u, err := base.Parse(loc); err == nil {
				links = append(links, htmlx.Link{URL: u})
			}
		}
		for _, l := range links {
			if sameOrigin(env.Target, l.URL) && !seeded {
				linked[l.URL.Path] = true
			}
		}
		for _, f := range pageForms {
			if !sameOrigin(env.Target, f.Action) {
				continue
			}
			if !seeded {
				linked[f.Action.Path] = true
			}
			points.add(inject.FromForm(f, "form@"+base.String())...)
			if k := formKey(f); !seenForms[k] {
				seenForms[k] = true
				forms = append(forms, facts.Form{Page: base, Form: f})
			}
		}
		for _, l := range links {
			u := l.URL
			if !facts.UnderTarget(env, u) || staticExt.MatchString(u.Path) || !points.follow(l) {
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
			queue = append(queue, item{u: u, depth: depth + 1, seeded: seeded, dropOnError: l.Scripted})
		}
	}

	enqueue(root, 0, false)
	// Where signing in led (the app's start page: WebGoat's start.mvc,
	// when its root is a 404 once signed in), crawled as the target is.
	if s, ok := engine.Get(env.KB, facts.Session); ok && s.Landing != nil {
		env.Log.Debug("crawling from where signing in led", "url", s.Landing.String(), "under_target", facts.UnderTarget(env, s.Landing))
	}
	if s, ok := engine.Get(env.KB, facts.Session); ok {
		// Where signing in led, and where signing in to the administration
		// did (its own sign-in: Joomla's /administrator/).
		for _, l := range []*url.URL{s.AdminLanding, s.Landing} {
			if l == nil || !facts.UnderTarget(env, l) {
				continue
			}
			u := *l
			u.Fragment, u.RawFragment = "", ""
			if k := normalize(&u); !visited[k] {
				visited[k] = true
				queue = append([]item{{u: &u, depth: 0}}, queue...)
			}
		}
	}
	queue = seed(env, queue, visited, points, maxPages)
	// Pages on a route the target refuses as too many, paused for long
	// (BookStack's exports), are put off, not waited on: the crawl goes on,
	// and they come back as their routes answer again.
	var deferred []item
	fetched := map[string]int{}
	var deferUntil time.Time
	for (len(queue) > 0 || len(deferred) > 0) && len(pages) < maxPages {
		deferred, queue = requeueReady(env, deferred, queue)
		if len(queue) == 0 {
			// Only pages put off: wait for the first route to answer,
			// within maxCrawlDefer.
			if deferUntil.IsZero() {
				deferUntil = time.Now().Add(maxCrawlDefer)
			}
			at := earliestReady(env, deferred)
			if at.IsZero() || at.After(deferUntil) {
				break
			}
			t := time.NewTimer(time.Until(at))
			select {
			case <-ctx.Done():
				t.Stop()
				return ctx.Err()
			case <-t.C:
			}
			continue
		}
		// Fetch the next batch concurrently, then process it in queue order.
		// Pages not seen yet come before more of the same page, should the
		// limit be reached.
		if len(pages)+len(queue) > maxPages {
			newFirst(queue, fetched)
		}
		n := min(len(queue), maxPages-len(pages), crawlBatch)
		batch := queue[:n]
		queue = queue[n:]
		results, throttled := fetchAll(ctx, env, batch)
		if err := ctx.Err(); err != nil {
			return err
		}
		for i, it := range batch {
			fetched[pageShape(it.u)]++
			ex := results[i]
			if throttled[i] && it.tries < maxCrawlTries {
				it.tries++
				deferred = append(deferred, it)
				continue
			}
			if ex == nil {
				continue
			}
			if it.dropOnError && ex.Response.StatusCode >= 400 {
				continue // a robots.txt rule for content that is gone, or not ours to see
			}
			pages = append(pages, ex)
			// Redirects are followed whatever their body says it is (a 302
			// with a JSON or plain-text body), as yawast-ng's spider did.
			if isHTML(ex) || (ex.Response.StatusCode >= 300 && ex.Response.StatusCode < 400 && ex.Response.Header.Get("Location") != "") {
				enqueue(ex, it.depth, it.seeded)
			}
		}
	}
	if dir := facts.TargetDir(env); dir != "/" {
		env.Note("the crawl stayed under " + dir + ", the target's directory; to crawl the whole site, scan its root")
	}
	if len(queue) > 0 {
		env.Note(fmt.Sprintf("crawl stopped at the page limit (%d); %d more URLs were found but not visited; "+
			"raise --max-pages to crawl more", maxPages, len(queue)))
	}
	if len(deferred) > 0 {
		var urls []string
		for _, it := range deferred[:min(len(deferred), 5)] {
			urls = append(urls, it.u.String())
		}
		env.Note(fmt.Sprintf("%d pages weren't crawled: their routes refused requests as too many, and didn't answer again "+
			"in time: %s", len(deferred), strings.Join(urls, ", ")))
	}

	observeCrawl(env, pages, len(linked), forms, points.list, maxPages, len(queue) > 0)
	points.held.Note(env, "were not followed or tested")

	paths := make([]string, 0, len(linked))
	for p := range linked {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	engine.Append(env.KB, facts.LinkedPaths, paths...)
	engine.Append(env.KB, facts.Pages, pages...)
	engine.Append(env.KB, facts.Points, points.list...)
	engine.Append(env.KB, facts.Forms, forms...)
	env.Log.Debug("crawl complete", "pages", len(pages), "points", len(points.list))
	return nil
}

// Pages put off on throttled routes.
const (
	// maxCrawlDefer is how long the crawl waits, once nothing else is left,
	// for the routes of the pages it put off.
	maxCrawlDefer = 2 * time.Minute
	// maxCrawlTries is how many times a page is put off.
	maxCrawlTries = 3
)

// newFirst sorts the queue by how many URLs of each one's page, by its path,
// were fetched or come before it, keeping the crawl's order otherwise.
// Dolibarr's lists link to themselves sorted, filtered, and for print, and
// used up the limit before pages the menu lists were reached.
func newFirst(queue []item, fetched map[string]int) {
	before := maps.Clone(fetched)
	for i := range queue {
		k := pageShape(queue[i].u)
		queue[i].rank = before[k]
		before[k]++
	}
	slices.SortStableFunc(queue, func(a, b item) int { return a.rank - b.rank })
}

var numbers = regexp.MustCompile(`\d+`)

// screenParam names a parameter that picks what a page does, where its
// value is a word: card.php?action=create is another page than card.php,
// with a form of its own.
var (
	screenParam = regexp.MustCompile(`(?i)^(?:action|act|do|op|mode|cmd|task|func|method|module|view|tab|route)$`)
	screenWord  = regexp.MustCompile(`^[A-Za-z][\w-]{1,30}$`)
)

// pageShape is the URL's path with its numbers masked: /user/12 and /user/15
// are one page of an application. What picks a screen of it stays.
func pageShape(u *url.URL) string {
	shape := numbers.ReplaceAllString(u.Path, "0")
	q := u.Query()
	for _, k := range slices.Sorted(maps.Keys(q)) {
		if v := q.Get(k); screenParam.MatchString(k) && screenWord.MatchString(v) {
			shape += "|" + strings.ToLower(k) + "=" + v
		}
	}
	return shape
}

// requeueReady moves the pages put off whose routes answer again to the
// queue.
func requeueReady(env *engine.Env, deferred, queue []item) ([]item, []item) {
	kept := deferred[:0]
	for _, it := range deferred {
		if at, ok := env.HTTP.RouteReadyAt(http.MethodGet, it.u); ok && !time.Now().Before(at) {
			queue = append(queue, it)
			continue
		}
		kept = append(kept, it)
	}
	return kept, queue
}

// earliestReady is when the first route of the pages put off answers
// again; zero when none will (each was given up on).
func earliestReady(env *engine.Env, deferred []item) time.Time {
	var first time.Time
	for _, it := range deferred {
		if at, ok := env.HTTP.RouteReadyAt(http.MethodGet, it.u); ok && (first.IsZero() || at.Before(first)) {
			first = at
			if at.IsZero() {
				return time.Now()
			}
		}
	}
	return first
}

// fetchAll requests the batch's URLs with up to crawlWorkers in flight;
// failed requests leave nil, and those refused as too many on a route
// paused for long are marked throttled.
func fetchAll(ctx context.Context, env *engine.Env, batch []item) ([]*httpx.Exchange, []bool) {
	results := make([]*httpx.Exchange, len(batch))
	throttled := make([]bool, len(batch))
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
				throttled[i] = errors.Is(err, httpx.ErrThrottled)
				env.Log.Debug("crawl request failed", "url", it.u, "err", err)
				return
			}
			results[i] = ex
		}()
	}
	wg.Wait()
	return results, throttled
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
		return usableURLs(env, engine.Slice(env.KB, key), points, source)
	}
	robots := usable(facts.RobotsPaths, "robots.txt")
	listed := usable(facts.SitemapURLs, "sitemap")
	var hitURLs []*url.URL
	for _, h := range engine.Slice(env.KB, facts.WordlistHits) {
		hitURLs = append(hitURLs, h.Exchange.Request.URL)
	}
	sort.Slice(hitURLs, func(i, j int) bool { return hitURLs[i].String() < hitURLs[j].String() })
	found := usableURLs(env, hitURLs, points, "wordlist")
	dsNames := usable(facts.DSStoreURLs, ".DS_Store")
	items := func(urls []*url.URL, limit int, dropOnError bool) []item {
		var out []item
		for _, u := range urls {
			if len(out) >= limit {
				break
			}
			if k := normalize(u); !visited[k] {
				visited[k] = true
				out = append(out, item{u: u, depth: 1, seeded: true, dropOnError: dropOnError})
			}
		}
		return out
	}
	lists := [][]item{
		queue,
		items(robots, max(1, maxPages/4), true),
		items(sampleSitemap(listed, max(1, maxPages/2)), len(listed), false),
		items(found, max(1, maxPages/4), true),
		items(dsNames, max(1, maxPages/4), true),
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

// usableURLs filters seed URLs to crawlable, in-scope ones and adds their
// query parameters as injection points.
func usableURLs(env *engine.Env, urls []*url.URL, points *pointSet, source string) []*url.URL {
	var out []*url.URL
	for _, u := range urls {
		if !facts.UnderTarget(env, u) || staticExt.MatchString(u.Path) || !points.follow(htmlx.Link{URL: u}) {
			continue
		}
		points.add(inject.FromURL(u, source)...)
		out = append(out, u)
	}
	return out
}

type item struct {
	u     *url.URL
	depth int
	// seeded: reached through a seed, not by links from the target.
	seeded bool
	// dropOnError: a robots.txt or wordlist seed, not kept if it errors.
	dropOnError bool
	// rank is newFirst's.
	rank int
	// tries counts the times it was put off, its route refusing.
	tries int
}

// pointSet collects injection points once each, leaving out those that
// look destructive (inject.Hazard), and holds back links of the same kind.
type pointSet struct {
	env  *engine.Env
	seen map[string]int // by Point.Key: its index in list, or -1 where held
	list []inject.Point
	held facts.Held
}

func newPointSet(env *engine.Env) *pointSet { return &pointSet{env: env, seen: map[string]int{}} }

func (s *pointSet) add(pts ...inject.Point) {
	for _, p := range pts {
		k := p.Key()
		if i, ok := s.seen[k]; ok {
			if i >= 0 {
				s.list[i].AlsoSeen(p)
			}
			continue
		}
		s.seen[k] = -1
		if !s.held.Hold(s.env, p.Method, p.URL.Path, p.Hazard()) {
			s.seen[k] = len(s.list)
			s.list = append(s.list, p)
		}
	}
}

// follow reports whether a link may be followed: not one that looks
// destructive (deleting, signing out), by its URL, its text, or the page
// asking for confirmation.
func (s *pointSet) follow(l htmlx.Link) bool {
	h := inject.HazardOf("GET", l.URL, inject.Signals{Labels: []string{l.Text}, Confirms: l.Confirms})
	return !s.held.Hold(s.env, "GET", l.URL.Path, h)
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

// maxPointItems bounds the injection points listed in an observation.
const maxPointItems = 500

func observeCrawl(env *engine.Env, pages []*httpx.Exchange, linked int, forms []facts.Form, points []inject.Point, maxPages int, stopped bool) {
	site := env.Target.String()
	env.Observe(finding.Observation{Kind: "crawl", Subject: site, Data: map[string]string{
		"pages": strconv.Itoa(len(pages)), "linked_paths": strconv.Itoa(linked), "forms": strconv.Itoa(len(forms)),
		"injection_points": strconv.Itoa(len(points)), "max_pages": strconv.Itoa(maxPages),
		"stopped_at_limit": strconv.FormatBool(stopped),
	}})
	if len(points) == 0 {
		return
	}
	items := make([]string, 0, len(points))
	for _, p := range points {
		items = append(items, fmt.Sprintf("%s %s %s (%s)", p.Method, p.URL.Path, p.Name, p.Location))
	}
	sort.Strings(items)
	data := map[string]string{"count": strconv.Itoa(len(items))}
	if len(items) > maxPointItems {
		items = items[:maxPointItems]
		data["truncated"] = "true"
	}
	env.Observe(finding.Observation{Kind: "injection.points", Subject: site, Items: items, Data: data})
}
