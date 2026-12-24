package auth

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/storing"
)

func init() { storing.SetAccounts(otherAccounts) }

// maxViewers bounds the other accounts stored values are looked for as.
const maxViewers = 3

// viewers are the scan's other accounts, each signed in, and what it's
// shown found, once: auth.cross-account and the checks that store values
// share them.
type viewers struct {
	mu sync.Mutex
	of map[*auth.Account]*viewerEntry
}

type viewerEntry struct {
	once    sync.Once
	v       *storing.Viewer
	problem string
}

var viewersKey = engine.NewKey[*viewers]("auth.viewers")

// viewerOf returns acct signed in, with the pages it's shown, or why it
// couldn't be.
func viewerOf(ctx context.Context, env *engine.Env, acct *auth.Account) (*storing.Viewer, string) {
	all := engine.GetOrInit(env.KB, viewersKey, func() *viewers { return &viewers{of: map[*auth.Account]*viewerEntry{}} })
	all.mu.Lock()
	e := all.of[acct]
	if e == nil {
		e = &viewerEntry{}
		all.of[acct] = e
	}
	all.mu.Unlock()
	e.once.Do(func() {
		// Apart, so the scan's own session stays as it is.
		in, problem := signInAccount(ctx, env, acct, signInApart)
		if problem != "" {
			e.problem = problem
			return
		}
		var loginURL *url.URL
		if info, ok := engine.Get(env.KB, facts.Session); ok {
			loginURL = info.LoginURL
		}
		v := storing.NewViewer(acct.Name, acct.RoleName(), in.session)
		v.Landing = in.landing
		v.SignIn = func(ctx context.Context) (*httpx.Session, error) {
			again, problem := signInAccount(ctx, env, acct, signInApart)
			if problem != "" {
				return nil, errors.New(problem)
			}
			return again.session, nil
		}
		v.SignedOut = func(ex *httpx.Exchange) bool { return sentToSignIn(ex, loginURL) }
		v.Pages = crawlAs(ctx, env, v, loginURL)
		e.v = v
	})
	return e.v, e.problem
}

// sentToSignIn reports whether a response asks for a sign-in: a 401, a
// redirect to the sign-in page, or the page itself.
func sentToSignIn(ex *httpx.Exchange, loginURL *url.URL) bool {
	if ex.Response.StatusCode == 401 {
		return true
	}
	if loc := ex.Response.Header.Get("Location"); loc != "" && ex.Response.StatusCode >= 300 && ex.Response.StatusCode < 400 {
		to, err := ex.Request.URL.Parse(loc)
		return err == nil && (signInPath.MatchString(to.Path) || (loginURL != nil && to.Path == loginURL.Path))
	}
	return ex.Response.StatusCode == 200 && signInPage(ex, loginURL)
}

// otherAccounts are the scan's other accounts, those with the most access
// first (storing.Viewers).
func otherAccounts(ctx context.Context, env *engine.Env) []*storing.Viewer {
	if _, ok := engine.Get(env.KB, facts.Session); !ok || env.Settings.Auth == nil || len(env.Settings.Auth.Accounts) < 2 {
		return nil
	}
	accts := slices.Clone(env.Settings.Auth.Accounts[1:])
	slices.SortStableFunc(accts, func(a, b *auth.Account) int { return b.Rank() - a.Rank() })
	var out []*storing.Viewer
	var failed []string
	for _, a := range accts {
		if len(out) >= maxViewers || ctx.Err() != nil {
			break
		}
		if v, problem := viewerOf(ctx, env, a); v != nil {
			out = append(out, v)
		} else if problem != "" {
			failed = append(failed, a.Name+" ("+problem+")")
		}
	}
	if len(failed) > 0 {
		env.Log.Debug("accounts not signed in, to look for stored values as", "accounts", strings.Join(failed, "; "))
	}
	return out
}
