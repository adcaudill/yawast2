package auth_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/checks/auth"
	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/sqli"
	"github.com/adcaudill/yawast2/checks/recon"
	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// ssoApp signs in through pages a form sign-in can't drive: /sso/login, an
// identity provider's page whose username and password are inside a
// custom element's shadow root with an unlabelled button, then a consent
// page whose box must be ticked before "Allow". Sessions end after life
// requests (0: never).
func ssoApp(t *testing.T, life int) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	s := &sessions{ids: map[string]bool{}}
	var mu sync.Mutex
	uses := map[string]int{}
	var signIns atomic.Int64
	pending := map[string]bool{}
	signedIn := func(r *http.Request) bool {
		c, err := r.Cookie("sid")
		if err != nil || !s.valid(c.Value) {
			return false
		}
		mu.Lock()
		defer mu.Unlock()
		uses[c.Value]++
		return life == 0 || uses[c.Value] <= life
	}
	mux := http.NewServeMux()
	page := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><body>"+body+"</body></html>")
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		page(w, `<h1>Portal</h1><a href="/account">My account</a>`)
	})
	mux.HandleFunc("GET /sso/login", func(w http.ResponseWriter, _ *http.Request) {
		page(w, `<h1>Example ID</h1><x-signin></x-signin><script>
customElements.define('x-signin', class extends HTMLElement {
  connectedCallback() {
    const root = this.attachShadow({mode: 'open'});
    root.innerHTML = '<div><input id="u" aria-label="Email address"><input id="p" type="password" aria-label="Password">' +
      '<span role="button" id="go" tabindex="0">→</span></div>';
    root.getElementById('go').addEventListener('click', async () => {
      const r = await fetch('/sso/password', {method: 'POST', headers: {'Content-Type': 'application/x-www-form-urlencoded'},
        body: 'u=' + encodeURIComponent(root.getElementById('u').value) + '&p=' + encodeURIComponent(root.getElementById('p').value)});
      if (r.ok) location.href = '/sso/consent'; else document.body.insertAdjacentHTML('beforeend', '<p>Wrong email or password.</p>');
    });
  }
});</script>`)
	})
	mux.HandleFunc("POST /sso/password", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("u") != "alice@example.com" || r.FormValue("p") != "correct horse" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		pre := sessionID()
		mu.Lock()
		pending[pre] = true
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "pre", Value: pre, Path: "/", HttpOnly: true}) //nolint:gosec // a test app
	})
	mux.HandleFunc("GET /sso/consent", func(w http.ResponseWriter, _ *http.Request) {
		page(w, `<h1>Allow Portal to use your account?</h1><form method="post" action="/sso/consent">`+
			`<label><input type="checkbox" name="agree" value="1"> I agree</label> <button>Allow</button></form>`)
	})
	mux.HandleFunc("POST /sso/consent", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("pre")
		mu.Lock()
		ok := err == nil && pending[c.Value] && r.FormValue("agree") == "1"
		if ok {
			delete(pending, c.Value)
		}
		mu.Unlock()
		if !ok {
			page(w, `<p>Tick the box to continue.</p>`)
			return
		}
		signIns.Add(1)
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: s.issue(), Path: "/", HttpOnly: true}) //nolint:gosec // a test app
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /account", func(w http.ResponseWriter, r *http.Request) {
		if !signedIn(r) {
			http.Redirect(w, r, "/sso/login", http.StatusFound)
			return
		}
		page(w, `<h1>Account</h1><a href="/account/orders?id=7">Order 7</a> <a href="/account/a">A</a> <a href="/account/b">B</a>`)
	})
	mux.HandleFunc("GET /account/", func(w http.ResponseWriter, r *http.Request) {
		if !signedIn(r) {
			http.Redirect(w, r, "/sso/login", http.StatusFound)
			return
		}
		if r.URL.Path == "/account/orders" && strings.Count(r.URL.Query().Get("id"), "'")%2 == 1 {
			fmt.Fprint(w, "<p>"+sqlError+"</p>")
			return
		}
		page(w, "<p>Details</p>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &signIns
}

// recordingFor is a Chrome DevTools Recorder export of signing in to
// ssoApp at base, as Chrome writes one: alternative selectors (aria/,
// CSS, xpath/, pierce/, a chain into the shadow root), clicks with
// offsets, a change per field, and steps yawast skips. password is what
// the password step types.
func recordingFor(base, password string) string {
	return `{
  "title": "Sign in to Portal",
  "steps": [
    {"type": "setViewport", "width": 1280, "height": 800, "deviceScaleFactor": 1, "isMobile": false, "hasTouch": false, "isLandscape": false},
    {"type": "navigate", "url": "` + base + `/sso/login", "assertedEvents": [{"type": "navigation", "url": "` + base + `/sso/login", "title": ""}]},
    {"type": "click", "target": "main", "selectors": [["aria/Email address"], ["x-signin", "#u"], ["pierce/#u"]], "offsetX": 40, "offsetY": 9},
    {"type": "change", "value": "${user}", "selectors": [["aria/Email address"], ["x-signin", "#u"], ["pierce/#u"]], "target": "main"},
    {"type": "change", "value": "` + password + `", "selectors": [["x-signin", "#p"], ["pierce/#p"]], "target": "main"},
    {"type": "click", "target": "main", "selectors": [["x-signin", "#go"], ["pierce/#go"]], "offsetX": 5, "offsetY": 5,
     "assertedEvents": [{"type": "navigation", "url": "` + base + `/sso/consent", "title": ""}]},
    {"type": "click", "target": "main", "selectors": [["aria/I agree"], ["xpath///input[@name=\"agree\"]"], ["input[name=agree]"]], "offsetX": 6, "offsetY": 6},
    {"type": "click", "target": "main", "selectors": [["aria/Allow[role=\"button\"]"], ["text/Allow"], ["form > button"]], "offsetX": 20, "offsetY": 8},
    {"type": "keyUp", "key": "Enter", "target": "main"},
    {"type": "waitForElement", "selectors": [["text/Order 7"]]}
  ]
}`
}

func scriptAccount(t *testing.T, recording string) *authcfg.Account {
	t.Helper()
	path := filepath.Join(t.TempDir(), "login.json")
	if err := os.WriteFile(path, []byte(recording), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := authcfg.Parse([]byte(fmt.Sprintf("accounts:\n  - name: alice\n    script: {recording: %q, user: alice@example.com, password: \"correct horse\"}\n", path)))
	if err != nil {
		t.Fatal(err)
	}
	return c.Primary()
}

// A Chrome Recorder recording replayed: through the identity provider's
// shadow DOM and its consent page, and what's behind the sign-in tested.
func TestLoginScriptRecording(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	srv, signIns := ssoApp(t, 0)
	rep := scanSignedIn(t, srv.URL+"/", scriptAccount(t, recordingFor(srv.URL, "${password}")), sqli.Check{})
	s := enginetest.Observations(rep, "auth.session")
	if len(s) != 1 || s[0].Data["method"] != "script" || signIns.Load() != 1 {
		t.Fatalf("session: %+v (%d sign-ins)\nnotes: %s", s, signIns.Load(), notes(rep))
	}
	if f := enginetest.Find(rep, "inject.sqli"); len(f) != 1 || !strings.Contains(f[0].Location.URL, "/account/orders") {
		t.Fatalf("findings: %v\nnotes: %s", enginetest.RuleIDs(rep), notes(rep))
	}
}

// Steps written by hand, the same sign-in.
func TestLoginScriptSteps(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	srv, _ := ssoApp(t, 0)
	c, err := authcfg.Parse([]byte(`
accounts:
  - name: alice
    script:
      user: alice@example.com
      password: correct horse
      steps:
        - navigate: /sso/login
        - fill: {selector: "pierce/#u", value: "${user}"}
        - fill: {selector: "pierce/#p", value: "${password}"}
        - click: "pierce/#go"
        - click: "input[name=agree]"
        - click: "text/Allow"
        - wait: "text/Order 7"
`))
	if err != nil {
		t.Fatal(err)
	}
	rep := scanSignedIn(t, srv.URL+"/", c.Primary())
	if len(enginetest.Observations(rep, "auth.session")) != 1 {
		t.Fatalf("not signed in: %s", notes(rep))
	}
}

// A recording that types the password itself: it still signs in, the
// scan says to use ${password}, and the password is redacted.
func TestLoginScriptLiteralPassword(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	srv, _ := ssoApp(t, 0)
	rep := scanSignedIn(t, srv.URL+"/", scriptAccount(t, recordingFor(srv.URL, "correct horse")))
	if len(enginetest.Observations(rep, "auth.session")) != 1 || !strings.Contains(notes(rep), "replace it with ${password}") {
		t.Fatalf("notes: %s", notes(rep))
	}
}

// A step whose element never appears: the sign-in fails, naming the step.
func TestLoginScriptFails(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	srv, _ := ssoApp(t, 0)
	rec := strings.Replace(recordingFor(srv.URL, "${password}"), `"text/Order 7"`, `"#no-such-thing"`, 1)
	rec = strings.Replace(rec, `"type": "waitForElement",`, `"type": "waitForElement", "timeout": 1000,`, 1)
	rep := scanSignedIn(t, srv.URL+"/", scriptAccount(t, rec))
	if len(enginetest.Observations(rep, "auth.session")) != 0 || !strings.Contains(notes(rep), "the sign-in script failed at step 8 (waitForElement)") {
		t.Fatalf("notes: %s", notes(rep))
	}
}

// A session that ends mid-scan is signed in again by replaying the script.
func TestLoginScriptRestores(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	srv, signIns := ssoApp(t, 6)
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{Browsers: passkeyPool(t),
		Auth: authcfg.Accounts(scriptAccount(t, recordingFor(srv.URL, "${password}")))},
		recon.Root{}, auth.Login{}, discovery.Crawl{MaxPages: 20}, sqli.Check{})
	if signIns.Load() < 2 || rep.Incomplete != "" || len(enginetest.Find(rep, "inject.sqli")) != 1 {
		t.Fatalf("sign-ins %d, incomplete %q, findings %v\nnotes: %s", signIns.Load(), rep.Incomplete, enginetest.RuleIDs(rep), notes(rep))
	}
}
