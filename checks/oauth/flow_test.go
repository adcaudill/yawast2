package oauth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/auth"
	"github.com/adcaudill/yawast2/checks/recon"
	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// flowOpts are the flaws of a provider and a client.
type flowOpts struct {
	reuse        bool // the provider exchanges a code more than once
	noPKCECheck  bool // the provider issues tokens without checking the verifier
	noStateCheck bool // the client doesn't compare the state (nor use it up)
	noClientPKCE bool // the client sends no PKCE challenge
}

func rnd() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func s256(v string) string {
	sum := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type issued struct {
	client, challenge, redirect string
	used                        bool
}

type pending struct{ state, verifier string }

// flowApp is a provider (/idp/...), a confidential client signing in
// through it (/login, /callback, /), and a public client's link (/spa/...).
func flowApp(t *testing.T, o flowOpts) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	codes := map[string]*issued{}
	pre := map[string]*pending{} // the client's sign-ins in progress, by cookie
	sids := map[string]bool{}    // the client's sessions
	var srv *httptest.Server
	redirects := func() map[string]string {
		return map[string]string{"web": srv.URL + "/callback", "spa": srv.URL + "/spa/cb"}
	}
	// token exchanges a code as the provider does.
	token := func(client, secret, code, verifier, redirect string) (string, string) {
		mu.Lock()
		defer mu.Unlock()
		if client == "web" && secret != "web-secret" {
			return "", "invalid_client"
		}
		c := codes[code]
		if c == nil || c.client != client || c.redirect != redirect || (c.used && !o.reuse) {
			return "", "invalid_grant"
		}
		if c.challenge != "" && !o.noPKCECheck && s256(verifier) != c.challenge {
			return "", "invalid_grant"
		}
		c.used = true
		return "at-" + rnd(), ""
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /idp/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if redirects()[q.Get("client_id")] != q.Get("redirect_uri") {
			http.Error(w, "Invalid parameter: redirect_uri", http.StatusBadRequest)
			return
		}
		if c, err := r.Cookie("idp"); err != nil || c.Value != "alice" {
			fmt.Fprintf(w, `<html><head><title>Example ID</title></head><body><h1>Sign in to Example ID</h1><form method="post" action="/idp/login?%s">`+
				`<input name="username"><input name="password" type="password"><button>Sign in</button></form></body></html>`, r.URL.RawQuery)
			return
		}
		code := "c-" + rnd()
		mu.Lock()
		codes[code] = &issued{client: q.Get("client_id"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri")}
		mu.Unlock()
		http.Redirect(w, r, q.Get("redirect_uri")+"?code="+code+"&state="+url.QueryEscape(q.Get("state")), http.StatusFound)
	})
	mux.HandleFunc("POST /idp/login", func(w http.ResponseWriter, r *http.Request) {
		if r.PostFormValue("username") != "alice" || r.PostFormValue("password") != "Alice-pass-1" {
			http.Error(w, "wrong", http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "idp", Value: "alice", Path: "/idp"}) //nolint:gosec // a test app
		http.Redirect(w, r, "/idp/authorize?"+r.URL.RawQuery, http.StatusFound)
	})
	mux.HandleFunc("POST /idp/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		at, e := token(r.PostForm.Get("client_id"), r.PostForm.Get("client_secret"), r.PostForm.Get("code"), r.PostForm.Get("code_verifier"),
			r.PostForm.Get("redirect_uri"))
		w.Header().Set("Content-Type", "application/json")
		if e != "" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": e})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": at, "token_type": "Bearer"})
	})
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": srv.URL, "authorization_endpoint": srv.URL + "/idp/authorize",
			"token_endpoint": srv.URL + "/idp/token", "response_types_supported": []string{"code"}, "code_challenge_methods_supported": []string{"S256"}})
	})
	// The confidential client.
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		p := &pending{state: rnd()}
		q := url.Values{"client_id": {"web"}, "response_type": {"code"}, "redirect_uri": {srv.URL + "/callback"}, "state": {p.state}, "scope": {"openid"}}
		if !o.noClientPKCE {
			p.verifier = rnd() + rnd()
			q.Set("code_challenge", s256(p.verifier))
			q.Set("code_challenge_method", "S256")
		}
		id := rnd()
		mu.Lock()
		pre[id] = p
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "pre", Value: id, Path: "/"}) //nolint:gosec // a test app
		http.Redirect(w, r, srv.URL+"/idp/authorize?"+q.Encode(), http.StatusFound)
	})
	mux.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("pre")
		mu.Lock()
		var p *pending
		if err == nil {
			p = pre[c.Value]
			if !o.noStateCheck {
				delete(pre, c.Value) // a state is used once
			}
		}
		mu.Unlock()
		if p == nil || (!o.noStateCheck && r.URL.Query().Get("state") != p.state) {
			http.Error(w, "bad state", http.StatusBadRequest)
			return
		}
		if _, e := token("web", "web-secret", r.URL.Query().Get("code"), p.verifier, srv.URL+"/callback"); e != "" {
			http.Error(w, "sign-in failed: "+e, http.StatusBadRequest)
			return
		}
		sid := rnd()
		mu.Lock()
		sids[sid] = true
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, Path: "/", HttpOnly: true}) //nolint:gosec // a test app
		http.Redirect(w, r, "/", http.StatusFound)
	})
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("sid")
		mu.Lock()
		in := err == nil && sids[c.Value]
		mu.Unlock()
		if in {
			fmt.Fprint(w, `<html><head><title>Shop</title></head><body><h1>Your orders</h1><p>Signed in as alice.</p><a href="/logout">Sign out</a></body></html>`)
			return
		}
		// The public client's link: a static sign-in a single-page app would build.
		spa := url.Values{"client_id": {"spa"}, "response_type": {"code"}, "redirect_uri": {srv.URL + "/spa/cb"}, "state": {"s1"},
			"code_challenge": {s256("spa-verifier-spa-verifier-spa-verifier-01")}, "code_challenge_method": {"S256"}}
		fmt.Fprintf(w, `<html><head><title>Shop</title></head><body><h1>Welcome</h1><a href="/login">Sign in with Example ID</a> `+
			`<a href="/idp/authorize?%s">Open the app</a></body></html>`, spa.Encode())
	})
	mux.HandleFunc("GET /spa/cb", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body><script>/* the app exchanges the code */</script></body></html>`)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

var flowRules = []string{ruleCodeReuse, ruleStateUnchecked, ruleCodeInjection, rulePKCENotChecked}

func TestFlows(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a browser")
	}
	pool := browser.NewPool(browser.Config{})
	t.Cleanup(pool.Close)
	if !pool.Available() {
		t.Skip("no browser")
	}
	for _, tt := range []struct {
		name string
		o    flowOpts
		want map[string][]string
	}{
		{"a sound provider and client", flowOpts{}, map[string][]string{}},
		{"every flaw", flowOpts{reuse: true, noPKCECheck: true, noStateCheck: true, noClientPKCE: true}, map[string][]string{
			ruleCodeReuse:      {"spa provider", "web client"},
			ruleStateUnchecked: {"web client"},
			ruleCodeInjection:  {"web client"},
			rulePKCENotChecked: {"spa verifier"},
		}},
		{"a client without PKCE", flowOpts{noClientPKCE: true}, map[string][]string{ruleCodeInjection: {"web client"}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := flowApp(t, tt.o)
			accounts := authcfg.Accounts(authcfg.FormLogin("alice", "Alice-pass-1", srv.URL+"/login"))
			rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{Browsers: pool, Auth: accounts},
				recon.Root{}, auth.Login{}, Check{}, FlowCheck{})
			got := map[string][]string{}
			for _, r := range flowRules {
				for _, f := range enginetest.Find(rep, r) {
					got[r] = append(got[r], f.Key)
				}
				slices.Sort(got[r])
			}
			if fmt.Sprint(got) != fmt.Sprint(tt.want) {
				t.Errorf("got  %v\nwant %v", got, tt.want)
			}
		})
	}
}
