package discovery

import (
	"context"
	"path"
	"sync"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
)

// lazy is a comparison baseline computed at most once.
type lazy struct {
	once sync.Once
	ex   *httpx.Exchange
	cmp  *inject.Comparer // nil if there is nothing to compare against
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
	l.once.Do(func() {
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
				return
			}
			exs, names = append(exs, got), append(names, rnd)
		}
		if st := exs[0].Response.StatusCode; st >= 200 && st < 300 {
			l.ex, l.cmp = exs[0], inject.NewComparer(exs[0], exs[1], names...)
		}
	})
	return l.cmp != nil && l.cmp.Same(ex, l.ex, name)
}
