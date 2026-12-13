package auth_test

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// oauthServer is an authorization server and the API it issues tokens for.
type oauthServer struct {
	mu     sync.Mutex
	tokens map[string]int // token → requests it has served
	// bodyOnly refuses HTTP Basic client authentication (invalid_client),
	// as some servers do; maxUses ends a token after that many requests
	// (0: never), as a revoked or expired one.
	bodyOnly bool
	maxUses  int
	// firstUses ends the first token issued after that many requests
	// (later ones last).
	firstUses  int
	issued     atomic.Int64
	grants     []string // each token request's grant_type, scope, and audience
	firstToken string
}

func (o *oauthServer) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	id, secret, basic := r.BasicAuth()
	if !basic {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	w.Header().Set("Content-Type", "application/json")
	if (basic && o.bodyOnly) || id != "scanner" || secret != "client-s3cret" {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"client authentication failed"}`))
		return
	}
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	tok := "at-" + hex.EncodeToString(b)
	o.mu.Lock()
	o.tokens[tok] = 0
	o.grants = append(o.grants, r.PostForm.Get("grant_type")+" "+r.PostForm.Get("scope")+" "+r.PostForm.Get("audience"))
	o.mu.Unlock()
	o.issued.Add(1)
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": tok, "token_type": "Bearer", "expires_in": 3600})
}

func (o *oauthServer) allowed(r *http.Request) bool {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	n, known := o.tokens[tok]
	first := o.firstToken == "" || o.firstToken == tok
	if o.firstToken == "" {
		o.firstToken = tok
	}
	if !known || (o.maxUses > 0 && n >= o.maxUses) || (first && o.firstUses > 0 && n >= o.firstUses) {
		return false
	}
	o.tokens[tok] = n + 1
	return true
}

func newOAuth(t *testing.T, o *oauthServer) (api, tokenURL string) {
	t.Helper()
	o.tokens = map[string]int{}
	auth := httptest.NewServer(http.HandlerFunc(o.token))
	t.Cleanup(auth.Close)
	return guardedApp(t, o.allowed).URL, auth.URL + "/oauth/token"
}

func oauthAccount(tokenURL, secret, clientAuth string) *authcfg.Account {
	return &authcfg.Account{Name: "svc", OAuth2: &authcfg.OAuth2{TokenURL: tokenURL, ClientID: "scanner",
		ClientSecret: authcfg.NewSecret(secret), Scope: authcfg.Scopes{"read", "write"}, Audience: "https://api.test",
		ClientAuth: clientAuth}}
}

// The client credentials grant: the token goes with every request to the
// API, which is crawled and tested behind it, and is redacted.
func TestLoginOAuth2(t *testing.T) {
	t.Parallel()
	o := &oauthServer{}
	api, tokenURL := newOAuth(t, o)
	rep := scanAs(t, api+"/", oauthAccount(tokenURL, "client-s3cret", ""))
	s := enginetest.Observations(rep, "auth.session")
	if len(s) != 1 || s[0].Data["method"] != "oauth2" || s[0].Data["client"] != "scanner" || s[0].Data["authorization"] != "Bearer" {
		t.Fatalf("session: %+v\nnotes: %s", s, notes(rep))
	}
	if o.grants[0] != "client_credentials read write https://api.test" {
		t.Errorf("grant: %q", o.grants[0])
	}
	f := enginetest.Find(rep, "inject.sqli")
	if len(f) != 1 || !strings.Contains(f[0].Location.URL, "/items") {
		t.Fatalf("findings: %v\nnotes: %s", enginetest.RuleIDs(rep), notes(rep))
	}
	if a := strings.Join(f[0].Evidence.Request.Headers["Authorization"], ""); a != "[redacted]" {
		t.Errorf("Authorization in evidence: %q", a)
	}
}

// A server that accepts the client's credentials only in the form: HTTP
// Basic is refused, and the form is tried next.
func TestLoginOAuth2BodyAuth(t *testing.T) {
	t.Parallel()
	o := &oauthServer{bodyOnly: true}
	api, tokenURL := newOAuth(t, o)
	rep := scanAs(t, api+"/", oauthAccount(tokenURL, "client-s3cret", ""))
	if len(enginetest.Observations(rep, "auth.session")) != 1 {
		t.Fatalf("not signed in: %s", notes(rep))
	}
	// Given as basic, it isn't tried another way.
	rep = scanAs(t, api+"/", oauthAccount(tokenURL, "client-s3cret", authcfg.ClientAuthBasic))
	if len(enginetest.Observations(rep, "auth.session")) != 0 || !strings.Contains(notes(rep), "invalid_client") {
		t.Errorf("basic only: %s", notes(rep))
	}
}

// A wrong secret: the scan goes on signed out, with the server's reason.
func TestLoginOAuth2Refused(t *testing.T) {
	t.Parallel()
	o := &oauthServer{}
	api, tokenURL := newOAuth(t, o)
	rep := scanAs(t, api+"/", oauthAccount(tokenURL, "wrong-secret", ""))
	if len(enginetest.Observations(rep, "auth.session")) != 0 ||
		!strings.Contains(notes(rep), "the token endpoint refused the request (401 invalid_client): client authentication failed") {
		t.Errorf("notes: %s", notes(rep))
	}
	if strings.Contains(fmt.Sprint(rep), "wrong-secret") {
		t.Error("the secret is in the report")
	}
}

// A token that stops working mid-scan (revoked, or expired early) is
// replaced by a new one, and the scan stays complete.
func TestLoginOAuth2Lost(t *testing.T) {
	t.Parallel()
	o := &oauthServer{maxUses: 3}
	api, tokenURL := newOAuth(t, o)
	rep := scanAs(t, api+"/", oauthAccount(tokenURL, "client-s3cret", ""))
	if rep.Incomplete != "" {
		t.Fatalf("incomplete: %s\nnotes: %s", rep.Incomplete, notes(rep))
	}
	if o.issued.Load() < 2 || !strings.Contains(notes(rep), "signed in again") {
		t.Errorf("tokens issued: %d\nnotes: %s", o.issued.Load(), notes(rep))
	}
	if len(enginetest.Find(rep, "inject.sqli")) != 1 {
		t.Errorf("findings: %v\nnotes: %s", enginetest.RuleIDs(rep), notes(rep))
	}
}

// A token that stops working before the scan has seen any page served
// (the first refusal on a path never fetched before): the target page,
// which answered at sign-in, confirms it's lost, and a new one is fetched.
func TestLoginOAuth2LostAtOnce(t *testing.T) {
	t.Parallel()
	o := &oauthServer{firstUses: 1}
	api, tokenURL := newOAuth(t, o)
	rep := scanAs(t, api+"/", oauthAccount(tokenURL, "client-s3cret", ""))
	if rep.Incomplete != "" || o.issued.Load() < 2 || len(enginetest.Find(rep, "inject.sqli")) != 1 {
		t.Fatalf("incomplete %q, tokens %d, findings %v\nnotes: %s", rep.Incomplete, o.issued.Load(), enginetest.RuleIDs(rep), notes(rep))
	}
}
