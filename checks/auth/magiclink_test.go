package auth_test

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"

	"github.com/adcaudill/yawast2/checks/auth"
	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/sqli"
	"github.com/adcaudill/yawast2/checks/recon"
	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inbox"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// magicApp signs in by email: /login takes an address and emails a
// one-use sign-in link (mode "link"), a code (mode "code"), or a link
// that's dead on arrival (mode "dead"). Sessions end after life requests
// (0: never).
func magicApp(t *testing.T, box *imapmemserver.User, mode string, life int) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	s := &sessions{ids: map[string]bool{}}
	var mu sync.Mutex
	tokens := map[string]bool{}
	codes := map[string]string{} // pre-session → code
	uses := map[string]int{}
	var signIns atomic.Int64
	var srv *httptest.Server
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
	page := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><body>"+body+"</body></html>")
	}
	send := func(subject, body string) {
		msg := "From: Lab <no-reply@lab.example>\r\nTo: scan+magic@example.com\r\nSubject: " + subject + "\r\n" +
			"Date: " + time.Now().Format(time.RFC1123Z) + "\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" + body + "\r\n"
		if _, err := box.Append("INBOX", literal{bytes.NewReader([]byte(msg)), int64(len(msg))}, &imap.AppendOptions{}); err != nil {
			t.Error(err)
		}
	}
	form := `<h1>Sign in</h1><form method="post" action="/login"><label for="e">Email address</label><input id="e" name="email" type="email"><button>Send me a sign-in link</button></form>`
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) { page(w, `<a href="/login">Sign in</a>`) })
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) { page(w, form) })
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("email") != "scan+magic@example.com" {
			page(w, "<p>Check your inbox.</p>") // as sites do, whatever the address
			return
		}
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		tok := hex.EncodeToString(b)
		switch mode {
		case "code":
			code := fmt.Sprintf("%06d", int(b[0])<<8|int(b[1]))[:6]
			pre := sessionID()
			mu.Lock()
			codes[pre] = code
			mu.Unlock()
			send("Your sign-in code", "<p>Your sign-in code is <b>"+code+"</b>.</p>")
			http.SetCookie(w, &http.Cookie{Name: "pre", Value: pre, Path: "/", HttpOnly: true}) //nolint:gosec // a test app
			page(w, `<h1>Enter the code we emailed you</h1><form method="post" action="/login/code"><input name="code" autocomplete="one-time-code"><button>Sign in</button></form>`)
			return
		case "link":
			mu.Lock()
			tokens[tok] = true
			mu.Unlock()
		}
		send("Sign in to Lab", `<p>Click to sign in:</p><p><a href="`+srv.URL+`/auth/magic?token=`+tok+`">Sign in to Lab</a></p>`+
			`<p><a href="`+srv.URL+`/unsubscribe?u=1">Unsubscribe</a></p>`)
		page(w, "<h1>Check your inbox</h1><p>We sent you a link.</p>")
	})
	mux.HandleFunc("POST /login/code", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("pre")
		mu.Lock()
		ok := err == nil && codes[c.Value] != "" && codes[c.Value] == r.FormValue("code")
		mu.Unlock()
		if !ok {
			page(w, `<p>Wrong code.</p><form method="post" action="/login/code"><input name="code" autocomplete="one-time-code"><button>Sign in</button></form>`)
			return
		}
		signIns.Add(1)
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: s.issue(), Path: "/", HttpOnly: true}) //nolint:gosec // a test app
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /auth/magic", func(w http.ResponseWriter, r *http.Request) {
		tok := r.URL.Query().Get("token")
		mu.Lock()
		ok := tokens[tok]
		delete(tokens, tok)
		mu.Unlock()
		if !ok {
			page(w, "<h1>This link has expired</h1><p>Ask for a new one.</p>")
			return
		}
		signIns.Add(1)
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: s.issue(), Path: "/", HttpOnly: true}) //nolint:gosec // a test app
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /account", func(w http.ResponseWriter, r *http.Request) {
		if !signedIn(r) {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		page(w, `<h1>Account</h1><a href="/account/orders?id=7">Order 7</a> <a href="/account/a">A</a> <a href="/account/b">B</a>`)
	})
	mux.HandleFunc("GET /account/", func(w http.ResponseWriter, r *http.Request) {
		if !signedIn(r) {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		if r.URL.Path == "/account/orders" && strings.Count(r.URL.Query().Get("id"), "'")%2 == 1 {
			fmt.Fprint(w, "<p>"+sqlError+"</p>")
			return
		}
		page(w, "<p>Details</p>")
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &signIns
}

func magicScan(t *testing.T, target string, port int) *finding.Report {
	t.Helper()
	cfg := &authcfg.Inbox{Address: "scan@example.com", Wait: 20 * time.Second,
		IMAP: &authcfg.MailServer{Host: "127.0.0.1", Port: port, User: "scan@example.com", Password: authcfg.NewSecret("inbox-pass-1"), TLS: authcfg.MailTLSNone}}
	in, err := inbox.New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(in.Close)
	acct := &authcfg.Account{Name: "magic", MagicLink: &authcfg.MagicLink{Email: "scan+magic@example.com"}}
	return enginetest.RunWith(t, target, engine.Safe, engine.Settings{Browsers: passkeyPool(t), Auth: authcfg.Accounts(acct), Inbox: in},
		recon.Root{}, auth.Login{}, discovery.Crawl{MaxPages: 20}, sqli.Check{})
}

// A magic link: the address given, the emailed link followed, and what's
// behind the sign-in tested.
func TestLoginMagicLink(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	box, port := mailLab(t)
	srv, signIns := magicApp(t, box, "link", 0)
	rep := magicScan(t, srv.URL+"/", port)
	s := enginetest.Observations(rep, "auth.session")
	if len(s) != 1 || s[0].Data["method"] != "magic-link" || signIns.Load() != 1 {
		t.Fatalf("session: %+v (%d sign-ins)\nnotes: %s", s, signIns.Load(), notes(rep))
	}
	if len(enginetest.Find(rep, "inject.sqli")) != 1 {
		t.Fatalf("findings: %v\nnotes: %s", enginetest.RuleIDs(rep), notes(rep))
	}
	if len(enginetest.Find(rep, "auth.email-factor")) != 1 {
		t.Errorf("email as the only factor not reported: %v", enginetest.RuleIDs(rep))
	}
}

// A code emailed instead of a link.
func TestLoginMagicCode(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	box, port := mailLab(t)
	srv, _ := magicApp(t, box, "code", 0)
	rep := magicScan(t, srv.URL+"/", port)
	s := enginetest.Observations(rep, "auth.session")
	if len(s) != 1 || s[0].Data["second_factor"] != "email code" {
		t.Fatalf("session: %+v\nnotes: %s", s, notes(rep))
	}
}

// A link that doesn't sign in (expired) isn't taken for signed in.
func TestLoginMagicDead(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	box, port := mailLab(t)
	srv, _ := magicApp(t, box, "dead", 0)
	rep := magicScan(t, srv.URL+"/", port)
	if len(enginetest.Observations(rep, "auth.session")) != 0 || !strings.Contains(notes(rep), "didn't start a session") {
		t.Fatalf("notes: %s", notes(rep))
	}
}

// A session that keeps ending is signed in again with a new emailed link.
func TestLoginMagicRestores(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	box, port := mailLab(t)
	srv, signIns := magicApp(t, box, "link", 5)
	rep := magicScan(t, srv.URL+"/", port)
	if signIns.Load() < 2 || rep.Incomplete != "" || len(enginetest.Find(rep, "inject.sqli")) != 1 {
		t.Fatalf("sign-ins %d, incomplete %q, findings %v\nnotes: %s", signIns.Load(), rep.Incomplete, enginetest.RuleIDs(rep), notes(rep))
	}
}
