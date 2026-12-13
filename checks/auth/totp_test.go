package auth_test

import (
	"encoding/base32"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/inject/sqli"
	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/totp"
)

// totpSecretFor is a test account's authenticator secret, as a site shows
// it: one per test, since a code once entered isn't entered again (signing
// in again waits for the next one).
func totpSecretFor(name string) string {
	return base32.StdEncoding.EncodeToString([]byte(fmt.Sprintf("%-20s", "yawast-"+name)))
}

// totpApp signs in with a password, then asks for the authenticator's code
// on a page of its own, styled as codePage says: "autocomplete" (an input
// marked one-time-code), "named" (an input named otp), or "boxes" (six
// one-digit inputs), or "sameform" (the sign-in form again, refused with a
// 401, its email and password kept and a code input added, as Directus
// does). Codes are checked with a step's leeway either side,
// and a code once used is refused, as RFC 6238 says.
func totpApp(t *testing.T, codePage, secret string) *httptest.Server {
	t.Helper()
	key, err := totp.Parse(secret)
	if err != nil {
		t.Fatal(err)
	}
	s := &sessions{ids: map[string]bool{}}
	var mu sync.Mutex
	pending := map[string]bool{} // password accepted, code not yet
	used := map[string]bool{}
	signedIn := func(r *http.Request) bool {
		c, err := r.Cookie("sid")
		return err == nil && s.valid(c.Value)
	}
	codeForm := map[string]string{
		"autocomplete": `<label for="c">Enter the code from your app</label><input id="c" name="token" autocomplete="one-time-code" inputmode="numeric">`,
		"named":        `<input name="otp" placeholder="123456" maxlength="6">`,
		"boxes": `<div class="digits"><input name="d1" maxlength="1"><input name="d2" maxlength="1"><input name="d3" maxlength="1">` +
			`<input name="d4" maxlength="1"><input name="d5" maxlength="1"><input name="d6" maxlength="1"></div>`,
	}[codePage]
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body><h1>Shop</h1><a href="/login">Sign in</a></body></html>`)
	})
	loginForm := `<html><body><h1>Sign in</h1><form method="post" action="/login"><input name="email" type="email">` +
		`<input name="password" type="password"><button>Sign in</button></form></body></html>`
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, loginForm) })
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("email") != "alice@example.com" || r.FormValue("password") != "correct horse" {
			fmt.Fprint(w, loginForm)
			return
		}
		if codePage == "sameform" {
			// As Directus does: refused until the code comes, in the same
			// form, with the email and password kept.
			code := r.FormValue("otp")
			now := key.Step(time.Now())
			mu.Lock()
			ok := code != "" && !used[code] && (code == key.Code(now) || code == key.Code(now-1))
			if ok {
				used[code] = true
			}
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusUnauthorized)
				fmt.Fprint(w, `<html><body><h1>Sign in</h1><form method="post" action="/login">`+
					`<input name="email" type="email" value="alice@example.com"><input name="password" type="password" value="correct horse">`+
					`<input name="otp" autocomplete="one-time-code" placeholder="OTP"><button>Sign in</button></form></body></html>`)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: s.issue(), Path: "/", HttpOnly: true}) //nolint:gosec // a test app
			http.Redirect(w, r, "/account", http.StatusSeeOther)
			return
		}
		pre := sessionID()
		mu.Lock()
		pending[pre] = true
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "pre", Value: pre, Path: "/", HttpOnly: true}) //nolint:gosec // a test app
		http.Redirect(w, r, "/login/2fa", http.StatusSeeOther)
	})
	page := `<html><body><h1>Two-factor authentication</h1><form method="post" action="/login/2fa">` + codeForm +
		`<button>Verify</button></form></body></html>`
	mux.HandleFunc("GET /login/2fa", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, page) })
	mux.HandleFunc("POST /login/2fa", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		code := r.PostForm.Get("token") + r.PostForm.Get("otp")
		for i := 1; i <= 6; i++ {
			code += r.PostForm.Get(fmt.Sprintf("d%d", i))
		}
		c, err := r.Cookie("pre")
		now := key.Step(time.Now())
		mu.Lock()
		ok := err == nil && pending[c.Value] && !used[code] &&
			(code == key.Code(now) || code == key.Code(now-1) || code == key.Code(now+1))
		if ok {
			used[code] = true
			delete(pending, c.Value)
		}
		mu.Unlock()
		if !ok {
			fmt.Fprint(w, strings.Replace(page, "<form", "<p>That code didn't work.</p><form", 1))
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: s.issue(), Path: "/", HttpOnly: true}) //nolint:gosec // a test app
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /account", func(w http.ResponseWriter, r *http.Request) {
		if !signedIn(r) {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		fmt.Fprint(w, `<html><body><h1>Account</h1><a href="/account/orders?id=7">Order 7</a></body></html>`)
	})
	mux.HandleFunc("GET /account/orders", func(w http.ResponseWriter, r *http.Request) {
		if !signedIn(r) {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		if strings.Count(r.URL.Query().Get("id"), "'")%2 == 1 {
			fmt.Fprint(w, "<p>"+sqlError+"</p>")
			return
		}
		fmt.Fprint(w, "<p>Order details</p>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func totpAccount(secret string) *authcfg.Account {
	a := authcfg.FormLogin("alice@example.com", "correct horse", "")
	if secret != "" {
		s := authcfg.NewSecret(secret)
		a.Form.TOTP = &s
	}
	return a
}

// The code the account's authenticator shows is entered after the password,
// however the page asks for it, and what's behind the sign-in is tested.
func TestLoginTOTP(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	for _, style := range []string{"autocomplete", "named", "boxes", "sameform"} {
		t.Run(style, func(t *testing.T) {
			secret := totpSecretFor(style)
			srv := totpApp(t, style, secret)
			rep := scanSignedIn(t, srv.URL+"/", totpAccount(secret), sqli.Check{})
			s := enginetest.Observations(rep, "auth.session")
			if len(s) != 1 || s[0].Data["second_factor"] != "totp" {
				t.Fatalf("session: %+v\nnotes: %s", s, notes(rep))
			}
			if f := enginetest.Find(rep, "inject.sqli"); len(f) != 1 || !strings.Contains(f[0].Location.URL, "/account/orders") {
				t.Fatalf("findings: %v\nnotes: %s", enginetest.RuleIDs(rep), notes(rep))
			}
		})
	}
}

// Without the secret, a page asking for a code isn't taken for signed in;
// with a wrong one, the refusal is reported.
func TestLoginTOTPMissingOrWrong(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	srv := totpApp(t, "autocomplete", totpSecretFor("missing"))
	rep := scanSignedIn(t, srv.URL+"/", totpAccount(""))
	if len(enginetest.Observations(rep, "auth.session")) != 0 || !strings.Contains(notes(rep), "asks for a one-time code after the password") {
		t.Errorf("no secret: %s", notes(rep))
	}
	wrong := base32.StdEncoding.EncodeToString([]byte("not-the-right-secret"))
	rep = scanSignedIn(t, srv.URL+"/", totpAccount(wrong))
	if len(enginetest.Observations(rep, "auth.session")) != 0 || !strings.Contains(notes(rep), "the one-time code was refused") {
		t.Errorf("wrong secret: %s", notes(rep))
	}
}
