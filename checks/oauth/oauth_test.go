package oauth

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// opts are a provider's and a client's ways.
type opts struct {
	match     string // how the provider matches redirect URIs: exact, prefix, host (any path on the host), any
	signedIn  bool   // the provider redirects at once with a code (a signed-in user), instead of showing its sign-in page
	noState   bool   // the client sends no state
	noPKCE    bool   // the client sends no PKCE challenge
	plainPKCE bool   // the client's PKCE method is plain
	implicit  bool   // the provider grants response_type token to the client
	lax       bool   // the metadata lists the password grant, plain PKCE, token responses, and an open registration endpoint, and none of iss, PAR, DPoP, or client authentication by key; the provider takes plain PKCE and the password grant from the client
	formStart bool   // signing in starts with a form posted to /sso/start (with a token), not a link
}

// app is a provider (/oauth/...) and a client (/login, /callback) on one
// server.
func app(t *testing.T, o opts) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	registered := func() string { return srv.URL + "/callback" }
	matches := func(uri string) bool {
		reg := registered()
		switch o.match {
		case "any":
			return uri != ""
		case "prefix":
			return strings.HasPrefix(uri, reg)
		case "host":
			u, err := url.Parse(uri)
			r, _ := url.Parse(reg)
			return err == nil && u.Host == r.Host && u.Scheme == r.Scheme
		}
		return uri == reg
	}
	var startFlow func(http.ResponseWriter, *http.Request)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		if o.formStart {
			http.SetCookie(w, &http.Cookie{Name: "sess", Value: "s1", Path: "/"}) //nolint:gosec // a test app
			fmt.Fprint(w, `<html><body><form method="post" action="/sso/start"><input type="hidden" name="_token" value="t0ken">`+
				`<button>Log in with Example ID</button></form></body></html>`)
			return
		}
		fmt.Fprint(w, `<html><body><a href="/login">Sign in with Example ID</a></body></html>`)
	})
	mux.HandleFunc("POST /sso/start", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("sess"); err != nil || c.Value != "s1" || r.FormValue("_token") != "t0ken" {
			http.Error(w, "page expired", 419)
			return
		}
		startFlow(w, r)
	})
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		if o.formStart {
			http.NotFound(w, r) // only the form starts it
			return
		}
		startFlow(w, r)
	})
	startFlow = func(w http.ResponseWriter, r *http.Request) {
		q := url.Values{"client_id": {"shop-web"}, "response_type": {"code"}, "redirect_uri": {registered()}, "scope": {"openid profile"}}
		if !o.noState {
			q.Set("state", "st4te-"+fmt.Sprint(len(r.URL.Path)))
		}
		switch {
		case o.noPKCE:
		case o.plainPKCE:
			q.Set("code_challenge", "verifier-verifier-verifier-verifier-verifier-1")
			q.Set("code_challenge_method", "plain")
		default:
			q.Set("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
			q.Set("code_challenge_method", "S256")
		}
		http.Redirect(w, r, srv.URL+"/oauth/authorize?"+q.Encode(), http.StatusFound)
	}
	mux.HandleFunc("GET /oauth/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("client_id") != "shop-web" || !matches(q.Get("redirect_uri")) {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `<html><body><h1>Error</h1><p>Invalid parameter: redirect_uri</p></body></html>`)
			return
		}
		if strings.EqualFold(q.Get("code_challenge_method"), "plain") && !o.lax && !o.plainPKCE {
			http.Redirect(w, r, q.Get("redirect_uri")+"?error=invalid_request&error_description=plain+PKCE+not+allowed", http.StatusFound)
			return
		}
		if rt := q.Get("response_type"); rt != "code" && (!o.implicit || !strings.Contains(rt, "token")) {
			http.Redirect(w, r, q.Get("redirect_uri")+"?error=unsupported_response_type&state="+url.QueryEscape(q.Get("state")), http.StatusFound)
			return
		}
		if o.signedIn {
			http.Redirect(w, r, q.Get("redirect_uri")+"?code=c0de-"+q.Get("state")+"&state="+url.QueryEscape(q.Get("state")), http.StatusFound)
			return
		}
		// The sign-in page, with a session code of its own each time.
		fmt.Fprintf(w, `<html><body><h1>Sign in to Example ID</h1><form method="post" action="/oauth/login?session_code=%s">`+
			`<input name="username"><input name="password" type="password"><button>Sign in</button></form></body></html>`, randomish(r))
	})
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		m := map[string]any{"issuer": srv.URL, "authorization_endpoint": srv.URL + "/oauth/authorize", "token_endpoint": srv.URL + "/oauth/token",
			"response_types_supported": []string{"code"}, "grant_types_supported": []string{"authorization_code", "refresh_token"},
			"code_challenge_methods_supported": []string{"S256"},
			// Hardened: iss, PAR, DPoP, and client authentication by key.
			"authorization_response_iss_parameter_supported": true, "require_pushed_authorization_requests": true,
			"dpop_signing_alg_values_supported": []string{"ES256"}, "token_endpoint_auth_methods_supported": []string{"private_key_jwt"}}
		if o.lax {
			for _, k := range []string{"authorization_response_iss_parameter_supported", "require_pushed_authorization_requests",
				"dpop_signing_alg_values_supported"} {
				delete(m, k)
			}
			m["token_endpoint_auth_methods_supported"] = []string{"client_secret_basic", "client_secret_post"}
			m["response_types_supported"] = []string{"code", "token", "id_token token"}
			m["grant_types_supported"] = []string{"authorization_code", "refresh_token", "password", "implicit"}
			m["code_challenge_methods_supported"] = []string{"plain", "S256"}
			m["registration_endpoint"] = srv.URL + "/oauth/register"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(m)
	})
	mux.HandleFunc("POST /oauth/token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		if r.FormValue("grant_type") == "password" && o.lax {
			fmt.Fprint(w, `{"error":"invalid_grant","error_description":"Invalid user credentials"}`)
			return
		}
		fmt.Fprint(w, `{"error":"unauthorized_client","error_description":"Client not allowed for direct access grants"}`)
	})
	mux.HandleFunc("POST /oauth/register", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"error":"invalid_redirect_uri","error_description":"redirect_uris must be URLs"}`)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

var counter int

func randomish(*http.Request) string { counter++; return fmt.Sprintf("s%08d", counter*7919) }

func scan(t *testing.T, o opts) map[string]string {
	t.Helper()
	srv := app(t, o)
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, Check{})
	got := map[string]string{}
	for _, f := range rep.Findings {
		got[f.RuleID] = f.Evidence.Data["accepted"]
	}
	if len(enginetest.Observations(rep, "auth.oauth")) != 1 {
		t.Errorf("observations %v", enginetest.Observations(rep, "auth.oauth"))
	}
	return got
}

func TestOAuth(t *testing.T) {
	for _, tt := range []struct {
		name string
		o    opts
		want map[string]string
	}{
		{"a sound provider and client", opts{match: "exact"}, map[string]string{}},
		{"prefix matching, no state or PKCE, a lax provider", opts{match: "prefix", noState: true, noPKCE: true, lax: true, implicit: true},
			map[string]string{
				"auth.oauth.redirect-uri-loose": "an extra path, path traversal",
				"auth.oauth.state-missing":      "",
				"auth.oauth.pkce-missing":       "",
				"auth.oauth.pkce-plain":         "",
				"auth.oauth.password-grant":     "",
				"auth.oauth.open-registration":  "",
				"auth.oauth.implicit":           "",
				// Hardening the metadata doesn't offer.
				"auth.oauth.no-iss-parameter":             "",
				"auth.oauth.par-not-required":             "",
				"auth.oauth.no-sender-constrained-tokens": "",
				"auth.oauth.client-auth-shared-secret":    "",
			}},
		{"signing in starts with a form", opts{match: "exact", formStart: true}, map[string]string{}},
		{"any path on the host, plain PKCE", opts{match: "host", plainPKCE: true},
			map[string]string{"auth.oauth.redirect-uri-loose": "an extra path, path traversal", "auth.oauth.pkce-plain": ""}},
		{"any redirect URI", opts{match: "any"},
			map[string]string{"auth.oauth.redirect-uri": "another host, the host as a prefix, userinfo",
				"auth.oauth.redirect-uri-loose": "a subdomain, another port, an extra path, path traversal"}},
		{"any redirect URI, signed in: the code is sent there", opts{match: "any", signedIn: true},
			map[string]string{"auth.oauth.redirect-uri": "another host, the host as a prefix, userinfo",
				"auth.oauth.redirect-uri-loose": "a subdomain, another port, an extra path, path traversal"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := scan(t, tt.o)
			if fmt.Sprint(got) != fmt.Sprint(tt.want) {
				t.Errorf("got  %v\nwant %v", got, tt.want)
			}
		})
	}
}

// A redirect URI on another site, accepted with an immediate redirect, is
// certain; one judged by the page, firm.
func TestOAuthConfidence(t *testing.T) {
	for _, signedIn := range []bool{false, true} {
		srv := app(t, opts{match: "any", signedIn: signedIn})
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, Check{})
		f := enginetest.Find(rep, ruleRedirectURI)
		want := "firm"
		if signedIn {
			want = "certain"
		}
		if len(f) != 1 || f[0].Confidence.String() != want {
			t.Errorf("signed in %v: %v", signedIn, f)
		}
	}
}

func TestVariants(t *testing.T) {
	vs := variants("https://shop.example/callback")
	var names []string
	for _, v := range vs {
		names = append(names, v.name)
		if v.uri == "https://shop.example/callback" {
			t.Errorf("%s is the registered URI", v.name)
		}
	}
	if !slices.Contains(names, "plain HTTP") || len(vs) != 8 {
		t.Errorf("variants %v", names)
	}
	if w := wellKnown(mustParse("https://id.example/realms/shop/protocol/openid-connect/auth")); w[0] != "https://id.example/realms/shop/protocol/openid-connect/auth/.well-known/openid-configuration" ||
		!slices.Contains(w, "https://id.example/realms/shop/.well-known/openid-configuration") {
		t.Errorf("well-known %v", w)
	}
}

func mustParse(s string) *url.URL { u, _ := url.Parse(s); return u }
