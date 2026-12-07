package discovery

import (
	"bytes"
	"context"
	"path"
	"sync"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
)

// lazy is a comparison baseline computed at most once.
type lazy struct {
	mu     sync.Mutex
	done   bool
	tries  int
	failed bool // no baseline could be fetched
	ex     *httpx.Exchange
	cmp    *inject.Comparer // nil if there is nothing to compare against
}

// maxBaselineTries bounds the attempts at fetching a baseline.
const maxBaselineTries = 3

// load runs fetch until it succeeds (it reports whether it got its
// responses), at most maxBaselineTries times across calls: a request that
// failed once is tried again on the next call, rather than leaving the
// baseline missing for the rest of the scan.
func (l *lazy) load(fetch func() bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.done {
		return
	}
	l.tries++
	ok := fetch()
	if ok || l.tries >= maxBaselineTries {
		l.done, l.failed = true, !ok
	}
}

// pending reports a baseline that hasn't been fetched (yet, or ever).
func (l *lazy) pending() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return !l.done || l.failed
}

// lazyCache holds baselines by key; safe for concurrent use.
type lazyCache struct {
	mu sync.Mutex
	m  map[string]*lazy
}

func (c *lazyCache) get(key string) *lazy {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]*lazy{}
	}
	l, ok := c.m[key]
	if !ok {
		l = &lazy{}
		c.m[key] = l
	}
	return l
}

// notFound recognizes "soft 404" responses: sites that answer requests for
// missing content with a success status and a not-found (or home) page.
//
// For each form of name (a directory, an extension, a backup suffix) it
// requests two random names of that form, once and only when first needed,
// and learns the response's dynamic parts from the pair. A response that
// matches them, apart from the name it echoes, is the site's "not found".
type notFound struct {
	env   *engine.Env
	cache lazyCache
}

// matches reports whether ex, the response for name in directory dir (a
// cleaned path such as "/" or "/docs"), is the site's response for any name
// of the same form, which makeName produces from a random token (a trailing
// "/" makes it a directory). key identifies the form within the directory.
func (n *notFound) matches(ctx context.Context, ex *httpx.Exchange, dir, name, key string, makeName func(token string) string) bool {
	l := n.cache.get(dir + "|" + key)
	l.load(func() bool {
		var exs []*httpx.Exchange
		var names []string
		for range 2 {
			rnd := makeName(inject.Token(10))
			u := *ex.Request.URL
			u.Path, u.RawPath, u.RawQuery, u.Fragment = path.Join(dir, rnd), "", "", ""
			if len(rnd) > 0 && rnd[len(rnd)-1] == '/' {
				u.Path += "/"
			}
			got, err := n.env.HTTP.Get(ctx, (&u).String())
			if err != nil {
				return false
			}
			exs, names = append(exs, got), append(names, rnd)
		}
		if st := exs[0].Response.StatusCode; st >= 200 && st < 300 {
			l.ex, l.cmp = exs[0], inject.NewComparer(exs[0], exs[1], names...)
		}
		return true
	})
	// Without a baseline, nothing can be told from the site's not-found
	// page: the response doesn't count as found.
	if l.pending() {
		return true
	}
	if l.cmp == nil {
		return false
	}
	if l.cmp.Same(ex, l.ex, name) {
		return true
	}
	// A not-found page that changes with the name asked for ("did you
	// mean...", a search for the word) differs in more than the name; one
	// that is still nearly the same page is the not-found page, as
	// yawast-ng judged (a similarity of 0.9).
	return ex.Response.StatusCode == l.ex.Response.StatusCode && similarity(withoutName(ex.Body, name), l.ex.Body) >= softSimilarity
}

// softSimilarity is how alike a response and the not-found page must be
// for the response to be the not-found page.
const softSimilarity = 0.9

// withoutName removes the name a page echoes.
func withoutName(body []byte, name string) []byte {
	if name == "" {
		return body
	}
	return bytes.ReplaceAll(body, []byte(name), nil)
}

// similarity is the share of lines two bodies have in common (2·common /
// total, as difflib's quick_ratio): 1 for the same lines in any order.
func similarity(a, b []byte) float64 {
	la, lb := bytes.Split(a, []byte("\n")), bytes.Split(b, []byte("\n"))
	if len(la)+len(lb) == 0 {
		return 1
	}
	count := map[string]int{}
	for _, l := range lb {
		count[string(bytes.TrimSpace(l))]++
	}
	common := 0
	for _, l := range la {
		if k := string(bytes.TrimSpace(l)); count[k] > 0 {
			count[k]--
			common++
		}
	}
	return 2 * float64(common) / float64(len(la)+len(lb))
}
