package auth_test

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/adcaudill/yawast2/checks/auth"
	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/sqli"
	"github.com/adcaudill/yawast2/checks/recon"
	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// waUser is the passkey app's account.
type waUser struct {
	id          []byte
	name        string
	credentials []webauthn.Credential
}

func (u *waUser) WebAuthnID() []byte                         { return u.id }
func (u *waUser) WebAuthnName() string                       { return u.name }
func (u *waUser) WebAuthnDisplayName() string                { return u.name }
func (u *waUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

// passkeyApp is a site that signs in with a password or a passkey, checked
// by go-webauthn (a real relying party: signatures, challenges, origin, and
// counters verified). Signed in, /account/passkeys adds a passkey. With
// secondFactor, a passkey isn't a sign-in of its own: after the password,
// /login/key asks for it as it loads (a security key as a second factor).
type passkeyApp struct {
	*httptest.Server
	base         string
	wa           *webauthn.WebAuthn
	mu           sync.Mutex
	user         *waUser
	sessions     map[string]bool // signed in
	pending      map[string]bool // password accepted, key not yet (secondFactor)
	ceremonies   map[string]*webauthn.SessionData
	secondFactor bool
	asserted     int
}

const waJS = `
const dec = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4)), c => c.charCodeAt(0));
const enc = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
async function signIn(begin, finish) {
  const opts = await (await fetch(begin, {method: 'POST'})).json();
  const pk = opts.publicKey; pk.challenge = dec(pk.challenge);
  (pk.allowCredentials || []).forEach(c => c.id = dec(c.id));
  const c = await navigator.credentials.get({publicKey: pk});
  const r = await fetch(finish, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({
    id: c.id, rawId: enc(c.rawId), type: c.type, response: {authenticatorData: enc(c.response.authenticatorData),
    clientDataJSON: enc(c.response.clientDataJSON), signature: enc(c.response.signature),
    userHandle: c.response.userHandle ? enc(c.response.userHandle) : null}})});
  if (r.ok) location.href = '/account'; else document.getElementById('msg').textContent = 'That passkey was refused.';
}
async function addPasskey() {
  const opts = await (await fetch('/passkey/register/begin', {method: 'POST'})).json();
  const pk = opts.publicKey; pk.challenge = dec(pk.challenge); pk.user.id = dec(pk.user.id);
  (pk.excludeCredentials || []).forEach(c => c.id = dec(c.id));
  const c = await navigator.credentials.create({publicKey: pk});
  const r = await fetch('/passkey/register/finish', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({
    id: c.id, rawId: enc(c.rawId), type: c.type, response: {attestationObject: enc(c.response.attestationObject),
    clientDataJSON: enc(c.response.clientDataJSON)}})});
  document.getElementById('msg').textContent = r.ok ? 'Passkey added.' : 'Adding the passkey failed.';
}`

func newPasskeyApp(t *testing.T) *passkeyApp {
	t.Helper()
	a := &passkeyApp{user: &waUser{id: []byte("alice-user-handle-0001"), name: "alice"}, sessions: map[string]bool{},
		pending: map[string]bool{}, ceremonies: map[string]*webauthn.SessionData{}}
	// localhost, not 127.0.0.1: a relying party's ID is a domain, and
	// WebAuthn needs a secure context, which localhost is.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a.base = "http://localhost:" + fmt.Sprint(ln.Addr().(*net.TCPAddr).Port)
	if a.wa, err = webauthn.New(&webauthn.Config{RPID: "localhost", RPDisplayName: "Passkey lab", RPOrigins: []string{a.base}}); err != nil {
		t.Fatal(err)
	}
	a.Server = &httptest.Server{Listener: ln, Config: &http.Server{Handler: a.routes()}} //nolint:gosec // a test server
	a.Start()
	t.Cleanup(a.Close)
	return a
}

func (a *passkeyApp) cookie(r *http.Request, name string) string {
	if c, err := r.Cookie(name); err == nil {
		return c.Value
	}
	return ""
}

func (a *passkeyApp) signedIn(r *http.Request) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sessions[a.cookie(r, "sid")]
}

func (a *passkeyApp) issue(w http.ResponseWriter, name string, into map[string]bool) {
	id := sessionID()
	a.mu.Lock()
	into[id] = true
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: name, Value: id, Path: "/", HttpOnly: true}) //nolint:gosec // a test app
}

func (a *passkeyApp) page(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "text/html")
	fmt.Fprint(w, `<html><head><script>`+waJS+`</script></head><body>`+body+`<p id="msg"></p></body></html>`)
}

func (a *passkeyApp) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) { a.page(w, `<h1>Lab</h1><a href="/login">Sign in</a>`) })
	loginForm := `<h1>Sign in</h1><form method="post" action="/login"><input name="username"><input name="password" type="password">` +
		`<button>Sign in</button></form>`
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) {
		if a.secondFactor {
			a.page(w, loginForm)
			return
		}
		a.page(w, loginForm+`<button type="button" onclick="signIn('/passkey/login/begin', '/passkey/login/finish')">Sign in with a passkey</button>`)
	})
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("username") != "alice" || r.FormValue("password") != "correct horse" {
			a.page(w, `<p>Wrong username or password.</p>`+loginForm)
			return
		}
		if a.secondFactor {
			a.issue(w, "pre", a.pending)
			http.Redirect(w, r, "/login/key", http.StatusSeeOther)
			return
		}
		a.issue(w, "sid", a.sessions)
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /login/key", func(w http.ResponseWriter, _ *http.Request) {
		a.page(w, `<h1>Use your security key</h1><script>signIn('/passkey/key/begin', '/passkey/key/finish')</script>`)
	})
	ceremony := func(w http.ResponseWriter, v any, s *webauthn.SessionData) {
		id := sessionID()
		a.mu.Lock()
		a.ceremonies[id] = s
		a.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "wa", Value: id, Path: "/", HttpOnly: true}) //nolint:gosec // a test app
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	took := func(r *http.Request) *webauthn.SessionData {
		a.mu.Lock()
		defer a.mu.Unlock()
		id := a.cookie(r, "wa")
		s := a.ceremonies[id]
		delete(a.ceremonies, id)
		return s
	}
	finishLogin := func(w http.ResponseWriter, r *http.Request, discoverable bool) {
		s := took(r)
		if s == nil {
			http.Error(w, "no ceremony", http.StatusBadRequest)
			return
		}
		var cred *webauthn.Credential
		var err error
		if discoverable {
			cred, err = a.wa.FinishDiscoverableLogin(func(_, handle []byte) (webauthn.User, error) {
				if string(handle) != string(a.user.id) {
					return nil, fmt.Errorf("unknown user")
				}
				return a.user, nil
			}, *s, r)
		} else {
			cred, err = a.wa.FinishLogin(a.user, *s, r)
		}
		if err != nil {
			http.Error(w, "refused", http.StatusUnauthorized)
			return
		}
		a.mu.Lock()
		a.asserted++
		for i := range a.user.credentials {
			if string(a.user.credentials[i].ID) == string(cred.ID) {
				a.user.credentials[i].Authenticator.SignCount = cred.Authenticator.SignCount
			}
		}
		a.mu.Unlock()
		a.issue(w, "sid", a.sessions)
	}
	mux.HandleFunc("POST /passkey/login/begin", func(w http.ResponseWriter, _ *http.Request) {
		opts, s, err := a.wa.BeginDiscoverableLogin()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		ceremony(w, opts, s)
	})
	mux.HandleFunc("POST /passkey/login/finish", func(w http.ResponseWriter, r *http.Request) { finishLogin(w, r, true) })
	mux.HandleFunc("POST /passkey/key/begin", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		ok := a.pending[a.cookie(r, "pre")]
		a.mu.Unlock()
		if !ok {
			http.Error(w, "sign in first", http.StatusUnauthorized)
			return
		}
		opts, s, err := a.wa.BeginLogin(a.user)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		ceremony(w, opts, s)
	})
	mux.HandleFunc("POST /passkey/key/finish", func(w http.ResponseWriter, r *http.Request) { finishLogin(w, r, false) })
	mux.HandleFunc("GET /account", func(w http.ResponseWriter, r *http.Request) {
		if !a.signedIn(r) {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		a.page(w, `<h1>Account</h1><a href="/account/orders?id=7">Order 7</a> <a href="/account/passkeys">Passkeys</a>`)
	})
	mux.HandleFunc("GET /account/orders", func(w http.ResponseWriter, r *http.Request) {
		if !a.signedIn(r) {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		if strings.Count(r.URL.Query().Get("id"), "'")%2 == 1 {
			fmt.Fprint(w, "<p>"+sqlError+"</p>")
			return
		}
		fmt.Fprint(w, "<p>Order details</p>")
	})
	mux.HandleFunc("GET /account/passkeys", func(w http.ResponseWriter, r *http.Request) {
		if !a.signedIn(r) {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		a.page(w, `<h1>Passkeys</h1><button type="button" onclick="addPasskey()">Add a passkey</button>`)
	})
	mux.HandleFunc("POST /passkey/register/begin", func(w http.ResponseWriter, r *http.Request) {
		if !a.signedIn(r) {
			http.Error(w, "sign in first", http.StatusUnauthorized)
			return
		}
		opts, s, err := a.wa.BeginRegistration(a.user, webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		ceremony(w, opts, s)
	})
	mux.HandleFunc("POST /passkey/register/finish", func(w http.ResponseWriter, r *http.Request) {
		s := took(r)
		if s == nil || !a.signedIn(r) {
			http.Error(w, "no ceremony", http.StatusBadRequest)
			return
		}
		cred, err := a.wa.FinishRegistration(a.user, *s, r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		a.mu.Lock()
		a.user.credentials = append(a.user.credentials, *cred)
		a.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
	})
	return mux
}

func passkeyPool(t *testing.T) *browser.Pool {
	t.Helper()
	pool := browser.NewPool(browser.Config{})
	t.Cleanup(pool.Close)
	if !pool.Available() {
		t.Skip("no browser")
	}
	return pool
}

// register adds a passkey to the app's account as yawast auth passkey
// register does: signed in with the password, on its passkeys page.
func (a *passkeyApp) register(t *testing.T, pool *browser.Pool) *authcfg.PasskeyKey {
	t.Helper()
	var key *authcfg.PasskeyKey
	var failed error
	rep := enginetest.RunWith(t, a.base+"/", engine.Passive, engine.Settings{Browsers: pool,
		Auth: authcfg.Accounts(authcfg.FormLogin("alice", "correct horse", a.base+"/login"))},
		recon.Root{}, auth.Login{}, auth.RegisterPasskey{Page: "/account/passkeys", Name: "yawast",
			Done: func(k *authcfg.PasskeyKey, err error) { key, failed = k, err }})
	if key == nil {
		t.Fatalf("no passkey: %v\nnotes: %s", failed, notes(rep))
	}
	a.mu.Lock()
	n := len(a.user.credentials)
	a.mu.Unlock()
	if n != 1 || key.RPID != "localhost" || string(key.UserHandle) != string(a.user.id) {
		t.Fatalf("registered %d; key %+v", n, key)
	}
	return key
}

func passkeyAccount(t *testing.T, key *authcfg.PasskeyKey) *authcfg.Account {
	t.Helper()
	b, err := json.Marshal(key.File()) //nolint:gosec // a test passkey
	if err != nil {
		t.Fatal(err)
	}
	return &authcfg.Account{Name: "alice", Passkey: &authcfg.Passkey{Credential: authcfg.NewSecret(string(b))}}
}

// A passkey registered on the site's page, then signed in with alone: the
// site verifies the assertion, and what's behind the sign-in is tested.
func TestPasskey(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	app := newPasskeyApp(t)
	pool := passkeyPool(t)
	key := app.register(t, pool)

	rep := enginetest.RunWith(t, app.base+"/", engine.Safe, engine.Settings{Browsers: pool, Auth: authcfg.Accounts(passkeyAccount(t, key))},
		recon.Root{}, auth.Login{}, discovery.Crawl{MaxPages: 20}, sqli.Check{})
	s := enginetest.Observations(rep, "auth.session")
	if len(s) != 1 || s[0].Data["method"] != "passkey" {
		t.Fatalf("session: %+v\nnotes: %s", s, notes(rep))
	}
	if f := enginetest.Find(rep, "inject.sqli"); len(f) != 1 || !strings.Contains(f[0].Location.URL, "/account/orders") {
		t.Fatalf("findings: %v\nnotes: %s", enginetest.RuleIDs(rep), notes(rep))
	}
	app.mu.Lock()
	asserted := app.asserted
	app.mu.Unlock()
	if asserted == 0 {
		t.Fatal("the site never verified an assertion")
	}

	// Signing in again (a second scan) works: the counter only goes up.
	rep = enginetest.RunWith(t, app.base+"/", engine.Passive, engine.Settings{Browsers: pool, Auth: authcfg.Accounts(passkeyAccount(t, key))},
		recon.Root{}, auth.Login{})
	if len(enginetest.Observations(rep, "auth.session")) != 1 {
		t.Fatalf("signing in again: %s", notes(rep))
	}
}

// A passkey the site doesn't know is refused, and the scan says so.
func TestPasskeyRefused(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	app := newPasskeyApp(t)
	pool := passkeyPool(t)
	other := newPasskeyApp(t)
	key := other.register(t, pool) // registered on another site, with another RP origin but the same RP ID
	rep := enginetest.RunWith(t, app.base+"/", engine.Passive, engine.Settings{Browsers: pool, Auth: authcfg.Accounts(passkeyAccount(t, key))},
		recon.Root{}, auth.Login{})
	if len(enginetest.Observations(rep, "auth.session")) != 0 || !strings.Contains(notes(rep), "signing in with the passkey") {
		t.Fatalf("an unknown passkey: %s", notes(rep))
	}
}

// A passkey as a second factor: the password, then the site's security key
// page asks for it as it loads.
func TestPasskeySecondFactor(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	app := newPasskeyApp(t)
	pool := passkeyPool(t)
	key := app.register(t, pool)
	app.secondFactor = true

	acct := authcfg.FormLogin("alice", "correct horse", app.base+"/login")
	b, _ := json.Marshal(key.File()) //nolint:gosec // a test passkey
	s := authcfg.NewSecret(string(b))
	acct.Form.Passkey = &s
	rep := enginetest.RunWith(t, app.base+"/", engine.Safe, engine.Settings{Browsers: pool, Auth: authcfg.Accounts(acct)},
		recon.Root{}, auth.Login{}, discovery.Crawl{MaxPages: 20}, sqli.Check{})
	if len(enginetest.Observations(rep, "auth.session")) != 1 || len(enginetest.Find(rep, "inject.sqli")) != 1 {
		t.Fatalf("findings: %v\nnotes: %s", enginetest.RuleIDs(rep), notes(rep))
	}
	// Without the passkey, the key page isn't taken for signed in.
	rep = enginetest.RunWith(t, app.base+"/", engine.Passive, engine.Settings{Browsers: pool,
		Auth: authcfg.Accounts(authcfg.FormLogin("alice", "correct horse", app.base+"/login"))}, recon.Root{}, auth.Login{})
	if len(enginetest.Observations(rep, "auth.session")) != 0 || !strings.Contains(notes(rep), "asks for a passkey or security key") {
		t.Fatalf("signed in without the second factor: %s", notes(rep))
	}
}
