package discovery

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/internal/wordlist"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() {
	engine.Register(Wordlist{})
	engine.Register(Wordlist{Dirs: true})
	engine.Register(WordlistResults{})
}

const ruleWordlist = "http.files.wordlist"

const (
	wordlistWorkers = 8
	// maxWordlistHits stops a search that finds too much: a site that
	// answers every path, in a way the soft-404 comparison does not
	// recognize, would otherwise report thousands of entries.
	maxWordlistHits = 250
)

// Wordlist requests every entry of a wordlist from the web root: common file
// names, or common directory names (with a trailing slash). Responses with a
// 2xx status that are not the site's soft 404 for names of the same form are
// hits. Hits seed the crawler, so their pages are analyzed and their links
// and forms tested; WordlistResults reports the ones nothing links to.
//
// Both lists are opt-in: they send one request per entry (14,405 files,
// 21,332 directories with the embedded lists).
type Wordlist struct {
	Dirs bool
}

func (w Wordlist) list() string {
	if w.Dirs {
		return "dirs"
	}
	return "files"
}

func (w Wordlist) Meta() engine.Meta {
	m := engine.Meta{
		ID:            "discovery.wordlist.files",
		Name:          "Common files wordlist",
		Description:   "Requests common file names from the web root (14,405 entries; replace with --files-wordlist).",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Safe,
		OptIn:         true,
		Tags:          []string{"files", "wordlist"},
	}
	if w.Dirs {
		m.ID = "discovery.wordlist.dirs"
		m.Name = "Common directories wordlist"
		m.Description = "Requests common directory names from the web root (21,332 entries; replace with --dirs-wordlist)."
	}
	return m
}

func (w Wordlist) Run(ctx context.Context, env *engine.Env) error {
	words := env.Settings.FileWordlist
	if w.Dirs {
		words = env.Settings.DirWordlist
	}
	if words == nil {
		if w.Dirs {
			words = wordlist.Dirs()
		} else {
			words = wordlist.Files()
		}
	}
	// Names are tried in the target's directory: the root, or the
	// application the target names (https://host/app/).
	origin := &url.URL{Scheme: env.Target.Scheme, Host: env.Target.Host, Path: facts.TargetDir(env)}
	nf := &notFound{env: env}
	if !w.Dirs {
		// Guessed file names for a language the site does not run are
		// wasted requests (thousands of .php names on an ASP.NET site).
		var filtered stack.Filtered
		words, filtered = stackProfile(ctx, env).FilterPaths(words)
		if n := filtered.Note("file names"); n != "" {
			env.Note(n)
		}
	}

	ctx, stop := context.WithCancel(ctx)
	defer stop()
	results := make([]*httpx.Exchange, len(words))
	var hits atomic.Int32
	var tooMany atomic.Bool
	work := make(chan int)
	var wg sync.WaitGroup
	for range wordlistWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range work {
				if ex := w.probe(ctx, env, nf, origin, words[i]); ex != nil {
					results[i] = ex
					if hits.Add(1) > maxWordlistHits {
						tooMany.Store(true)
						stop()
					}
				}
			}
		}()
	}
feed:
	for i := range words {
		select {
		case work <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(work)
	wg.Wait()

	if tooMany.Load() {
		env.Note(fmt.Sprintf("stopped after %d hits: the site seems to answer most paths with a success status "+
			"that does not look like a not-found page, so results would be unreliable", maxWordlistHits))
		return nil
	}
	var found []facts.WordlistHit
	for _, ex := range results {
		if ex != nil {
			found = append(found, facts.WordlistHit{List: w.list(), Exchange: ex})
		}
	}
	engine.Append(env.KB, facts.WordlistHits, found...)
	env.Log.Debug("wordlist complete", "list", w.list(), "entries", len(words), "hits", len(found))
	return ctx.Err() // nil unless the scan was cancelled (stop() only follows tooMany)
}

// probe requests one entry, returning the response if it is a hit.
func (w Wordlist) probe(ctx context.Context, env *engine.Env, nf *notFound, origin *url.URL, word string) *httpx.Exchange {
	p := origin.Path + word
	if w.Dirs {
		p += "/"
	}
	u := *origin
	u.Path = p
	ex, err := env.HTTP.Get(ctx, u.String())
	if err != nil || ex.Response.StatusCode < 200 || ex.Response.StatusCode >= 300 {
		return nil
	}
	dir, name := path.Dir(strings.TrimSuffix(p, "/")), path.Base(word)
	ext, suffix := path.Ext(name), ""
	if w.Dirs {
		ext, suffix = "", "/"
	}
	if nf.matches(ctx, ex, dir, name, w.list()+"|"+ext, func(tok string) string { return tok + ext + suffix }) {
		return nil
	}
	return ex
}

// siteMetadata are files sites publish for clients and crawlers.
var siteMetadata = map[string]bool{
	"/robots.txt": true, "/favicon.ico": true, "/humans.txt": true, "/sitemap.xml": true,
	"/sitemap_index.xml": true, "/apple-touch-icon.png": true, "/manifest.json": true, "/ads.txt": true,
}

// WordlistResults reports wordlist hits that nothing links to. It runs after
// the crawl, so common names that are simply part of the site (a linked
// /login, or /static/ above linked assets) are not reported, nor are site
// metadata files or content another check already reported (env.Reported).
type WordlistResults struct{}

func (WordlistResults) Meta() engine.Meta {
	return engine.Meta{
		ID:   "discovery.wordlist.results",
		Name: "Unlinked content found by wordlists",
		Description: "Reports content found by the discovery.wordlist checks that the crawl did not find linked " +
			"(no requests; nothing to report unless a wordlist check ran).",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Passive,
		Tags:          []string{"files", "wordlist"},
		Rules:         []string{ruleWordlist},
	}
}

func (WordlistResults) Run(_ context.Context, env *engine.Env) error {
	hits := engine.Slice(env.KB, facts.WordlistHits)
	if len(hits) == 0 {
		return nil
	}
	known := map[string]bool{"": true}
	mark := func(p string) {
		for p = strings.TrimSuffix(p, "/"); ; p = path.Dir(p) {
			if known[p] {
				return
			}
			known[p] = true
			if p == "/" || p == "." || p == "" {
				return
			}
		}
	}
	mark(env.Target.Path)
	for _, p := range engine.Slice(env.KB, facts.LinkedPaths) {
		mark(p)
	}
	sort.SliceStable(hits, func(i, j int) bool {
		return hits[i].Exchange.Request.URL.Path < hits[j].Exchange.Request.URL.Path
	})
	for _, h := range hits {
		ex := h.Exchange
		p := ex.Request.URL.Path
		// Linked content, site metadata every site has, and content another
		// check already reported under a specific rule (an exposed .git, a
		// phpinfo page, a sitemap) are not news.
		if known[strings.TrimSuffix(p, "/")] || siteMetadata[strings.ToLower(p)] ||
			strings.HasPrefix(p, "/.well-known/") || env.Reported(ex.Request.URL) {
			continue
		}
		data := map[string]string{
			"list":         h.List,
			"status":       strconv.Itoa(ex.Response.StatusCode),
			"content_type": ex.Response.Header.Get("Content-Type"),
			"size":         strconv.Itoa(len(ex.Body)),
		}
		if t := htmlx.Title(ex.Body); t != "" {
			data["title"] = t
		}
		ev := ex.Evidence()
		ev.Data = data
		env.Emit(finding.Finding{
			RuleID:     ruleWordlist,
			Confidence: finding.ConfidenceFirm,
			Location:   finding.Location{URL: ex.Request.URL.String(), Method: http.MethodGet},
			Key:        p,
			Evidence:   ev,
		})
	}
	return nil
}

// stackProfile returns the stack profile for checks that run in the recon
// phase, when the target page may not have been fetched yet: it fetches the
// page itself then.
func stackProfile(ctx context.Context, env *engine.Env) *stack.Profile {
	if _, ok := engine.Get(env.KB, facts.Root); ok {
		return stack.Of(env)
	}
	ex, err := env.HTTP.Get(ctx, env.Target.String())
	if err != nil {
		return stack.FromExchanges(env.Settings)
	}
	return stack.FromExchanges(env.Settings, ex)
}
