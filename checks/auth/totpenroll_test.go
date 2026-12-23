package auth_test

import (
	"bytes"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"
	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"

	"github.com/adcaudill/yawast2/checks/auth"
	"github.com/adcaudill/yawast2/checks/recon"
	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inbox"
	"github.com/adcaudill/yawast2/internal/totp"
)

// enrollOpts are how a site sets up an authenticator app.
type enrollOpts struct {
	password bool // asks for the password before showing the secret
	hidden   bool // the key to type in shows only after "Can't scan it?"
	qrOnly   bool // no key to type in at all: only the QR code
	checkbox bool // a checkbox turns it on, and the setup shows below
	recovery bool // shows recovery codes once the code is confirmed
	sha256   bool // the otpauth URI asks for SHA256 and 8 digits

	// Flaws, for the second factor's checks (the defaults are sound).
	bypass      bool // a session after the password reaches the account page
	reuse       bool // a code signs in again within its step
	wide        bool // codes six minutes away sign in
	noLockout   bool // wrong codes never lock the account (sound: five do)
	reRecovery  bool // a recovery code signs in again
	easyDisable bool // the app is turned off with a button (sound: the password)
	weak        bool // an 80-bit secret
	leakQR      bool // the QR code is drawn by another site, from the secret in its URL
	showAgain   bool // the security page shows the secret once it's set up
	race        bool // a code (or recovery code) is checked, then recorded used a moment later: sessions sending it at once all pass

	// A password reset by email (a link on the sign-in page), and its
	// flaws: the reset page signs the browser in, or turns the second
	// factor off.
	reset        bool
	resetSignsIn bool
	resetOff     bool
	resetCode    bool // the reset form asks for the authenticator's code too, and then signs in (as Gitea)

	// Shapes the checks have to find their way around.
	recoveryApart bool // backup codes are made apart, from the security page, after a current code (as Redmine)
	recoveryLink  bool // the code prompt takes recovery codes on a page of their own ("Use a recovery code")
	plainDelete   bool // the app is removed with a plain "Delete" in its section (as Keycloak)
	nonces        bool // the account page differs on every load: signed in is told by status

	// Flaws of the code step and what's around it.
	anyCode      bool // any code signs in
	noCode       bool // a code step without the field signs in
	otherCode    bool // any account's code signs in
	userParam    bool // the code step names the account, and signs in the one it names
	keepSID      bool // the session ID from before the code is the signed-in one
	keepSessions bool // turning the second factor on leaves other sessions signed in
	unverified   bool // a wrong code turns the second factor on
	earlyChange  bool // the security page works before the code
	uncheckedOff bool // turning the app off asks for the password, and takes any
	addressLimit bool // wrong codes are counted by client address, from X-Forwarded-For
	raceLimit    bool // wrong codes are counted a moment after they're checked
	// growingDelay refuses every code for a time after a wrong one, longer
	// each time (as WordPress's Two Factor): here for the next 1, 3, 7...
	// codes, so that the tests' seventh is judged. quietDelay doesn't say so.
	growingDelay, quietDelay bool
	oldCodes                 bool // old recovery codes work after new ones are made
	basic                    bool // the API takes HTTP Basic with the password alone
	apiLogin                 bool // the API's sign-in gives a token for the password alone
	earlyToken               bool // the sign-in page's script gets the API's token before the code
	magic                    bool // an emailed link signs in without the code
	trustAny                 bool // a remembered device is remembered for every account
	trustKept                bool // a remembered device outlives a new password
}

type enrollUser struct {
	email, password string
	active          bool
	secret          []byte // the authenticator's secret, once confirmed
	pending         []byte // shown, not yet confirmed
	lastStep        int64  // the last step whose code signed in
	wrong           int    // wrong codes in a row
	hold            int    // codes still refused unjudged (growingDelay)
	recovery        map[string]bool
	devices         map[string]string // remembered devices, and the password they were remembered with
}

// qrPNG draws an otpauth URI as a QR code, as a data URI.
func qrPNG(t *testing.T, text string) string {
	t.Helper()
	m, err := qrcode.NewQRCodeWriter().Encode(text, gozxing.BarcodeFormat_QR_CODE, 200, 200, nil)
	if err != nil {
		t.Fatal(err)
	}
	img := image.NewGray(image.Rect(0, 0, m.GetWidth(), m.GetHeight()))
	for y := 0; y < m.GetHeight(); y++ {
		for x := 0; x < m.GetWidth(); x++ {
			if m.Get(x, y) {
				img.SetGray(x, y, color.Gray{})
			} else {
				img.SetGray(x, y, color.Gray{Y: 255})
			}
		}
	}
	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())
}

// enrollApp: sign-up confirmed by an emailed link, sign-in (with a code
// once an authenticator is set up), and a security page that sets one up
// as opts says.
func enrollApp(t *testing.T, box *imapmemserver.User, o enrollOpts) (*httptest.Server, func() []*enrollUser) {
	t.Helper()
	var mu sync.Mutex
	users := map[string]*enrollUser{}
	confirm := map[string]*enrollUser{}
	sids := map[string]*enrollUser{}
	half := map[string]*enrollUser{} // signed in with the password, the code to come
	reauthed := map[string]bool{}
	var srv *httptest.Server
	page := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><head><title>Vault</title></head><body>"+body+"</body></html>")
	}
	qrService := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uri := r.URL.Query().Get("data")
		data := qrPNG(t, uri)
		b, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(data, "data:image/png;base64,"))
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(b)
	}))
	t.Cleanup(qrService.Close)
	qrHost := strings.Replace(qrService.URL, "127.0.0.1", "localhost", 1)
	key := func(u *enrollUser) totp.Key {
		k := totp.Key{Secret: u.secret, Digits: 6, Period: 30 * time.Second, Algo: "SHA1"}
		if o.sha256 {
			k.Digits, k.Algo = 8, "SHA256"
		}
		return k
	}
	valid := func(k totp.Key, code string) bool {
		step := k.Step(totp.Now())
		for d := int64(-1); d <= 1; d++ {
			if k.Code(step+d) == code {
				return true
			}
		}
		return false
	}
	// loginCode checks a code at sign-in (mu held): a recovery code, or the
	// app's code, as the flaws say.
	byAddress := map[string]int{}
	loginCode := func(u *enrollUser, code string) bool {
		if o.anyCode {
			return code != ""
		}
		if o.otherCode {
			for _, x := range users {
				if x.secret != nil && x != u && valid(key(x), code) {
					return true
				}
			}
		}
		if o.growingDelay && u.hold > 0 {
			u.hold--
			return false
		}
		if !o.noLockout && !o.growingDelay && u.wrong >= 5 {
			return false
		}
		if used, ok := u.recovery[code]; ok && !o.recoveryLink && (!used || o.reRecovery) {
			u.recovery[code] = true
			u.wrong = 0
			return true
		}
		k := key(u)
		now := k.Step(totp.Now())
		span := int64(1)
		if o.wide {
			span = 12
		}
		for d := -span; d <= span; d++ {
			if k.Code(now+d) == code && (o.reuse || now+d > u.lastStep) {
				u.lastStep = max(u.lastStep, now+d)
				u.wrong = 0
				return true
			}
		}
		u.wrong++
		if o.growingDelay {
			u.hold = 1<<u.wrong - 1
		}
		return false
	}
	signedIn := func(r *http.Request) (*enrollUser, string) {
		c, err := r.Cookie("sid")
		if err != nil {
			return nil, ""
		}
		mu.Lock()
		defer mu.Unlock()
		if u := half[c.Value]; u != nil && (o.bypass || (o.earlyChange && strings.HasPrefix(r.URL.Path, "/account/security"))) {
			return u, c.Value
		}
		return sids[c.Value], c.Value
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		page(w, `<a href="/signup">Sign up</a> <a href="/login">Sign in</a>`)
	})
	mux.HandleFunc("GET /signup", func(w http.ResponseWriter, _ *http.Request) {
		page(w, `<h1>Create an account</h1><form method="post" action="/signup"><label>Email <input name="email" type="email"></label>`+
			`<label>Password <input name="password" type="password"></label><label>Repeat password <input name="password2" type="password"></label><button>Create account</button></form>`)
	})
	mux.HandleFunc("POST /signup", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		u := &enrollUser{email: r.PostForm.Get("email"), password: r.PostForm.Get("password")}
		tok := sessionID()
		mu.Lock()
		users[u.email] = u
		confirm[tok] = u
		mu.Unlock()
		mailTo(t, box, u.email, "Confirm your account", `<p><a href="`+srv.URL+`/confirm?t=`+tok+`">Confirm</a></p>`)
		page(w, "<p>Check your email to confirm your account.</p>")
	})
	mux.HandleFunc("GET /confirm", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if u := confirm[r.URL.Query().Get("t")]; u != nil {
			u.active = true
		}
		mu.Unlock()
		page(w, `<p>Confirmed. <a href="/login">Sign in</a></p>`)
	})
	loginForm := `<h1>Sign in</h1><form method="post" action="/login"><input name="login" placeholder="Email"><input name="password" type="password"><button>Sign in</button></form>`
	if o.reset {
		loginForm += `<p><a href="/forgot">Forgot your password?</a></p>`
		resets := map[string]*enrollUser{}
		forgot := `<h1>Reset your password</h1><form method="post" action="/forgot"><label>Email <input name="email" type="email"></label><button>Send reset link</button></form>`
		mux.HandleFunc("GET /forgot", func(w http.ResponseWriter, _ *http.Request) { page(w, forgot) })
		mux.HandleFunc("POST /forgot", func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			u := users[r.FormValue("email")]
			tok := sessionID()
			if u != nil {
				resets[tok] = u
			}
			mu.Unlock()
			if u != nil {
				mailTo(t, box, u.email, "Reset your password", `<p><a href="`+srv.URL+`/reset?t=`+tok+`">Reset your password</a></p>`)
			}
			page(w, "<p>If the address has an account, we sent a link to reset its password.</p>")
		})
		mux.HandleFunc("GET /reset", func(w http.ResponseWriter, r *http.Request) {
			page(w, `<h1>Choose a new password</h1><form method="post" action="/reset"><input type="hidden" name="t" value="`+r.URL.Query().Get("t")+`">`+
				`<label>New password <input name="password" type="password" autocomplete="new-password"></label>`+
				`<label>Confirm password <input name="password2" type="password" autocomplete="new-password"></label>`+
				map[bool]string{true: `<label for="passcode">Passcode</label><input id="passcode" name="passcode" type="number">`}[o.resetCode]+
				`<button>Set password</button></form>`)
		})
		mux.HandleFunc("POST /reset", func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			mu.Lock()
			u := resets[r.PostForm.Get("t")]
			ok := u != nil && r.PostForm.Get("password") != "" && r.PostForm.Get("password") == r.PostForm.Get("password2") &&
				(!o.resetCode || u.secret == nil || valid(key(u), r.PostForm.Get("passcode")))
			if ok {
				delete(resets, r.PostForm.Get("t"))
				u.password = r.PostForm.Get("password")
				if o.resetOff {
					u.secret = nil
				}
			}
			sid := sessionID()
			if ok && (o.resetSignsIn || o.resetCode) {
				sids[sid] = u
			}
			mu.Unlock()
			if !ok {
				page(w, "<p>That link has expired.</p>")
				return
			}
			if o.resetSignsIn || o.resetCode {
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, Path: "/", HttpOnly: true}) //nolint:gosec // a test app
				http.Redirect(w, r, "/account", http.StatusSeeOther)
				return
			}
			page(w, `<p>Your password was changed. <a href="/login">Sign in</a></p>`)
		})
	}
	loginForm += `<p><a href="/login/magic">Email me a sign-in link</a></p>`
	codeForm := `<h1>Two-factor authentication</h1><form method="post" action="/login/code"><label>Authentication code <input name="code" autocomplete="one-time-code"></label><label><input type="checkbox" name="remember"> Remember this device for 30 days</label><button>Verify</button></form>`
	if o.recoveryLink {
		codeForm += `<p><a href="/login/recovery">Use a recovery code</a></p>`
	}
	recoveryForm := `<h1>Recovery code</h1><form method="post" action="/login/recovery"><label>Recovery code <input name="recovery_code"></label><button>Verify</button></form>`
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) { page(w, loginForm) })
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		u := users[r.FormValue("login")]
		ok := u != nil && u.active && u.password == r.FormValue("password")
		sid := sessionID()
		twoFactor := ok && u.secret != nil
		if c, err := r.Cookie("device"); err == nil && twoFactor {
			for _, x := range users {
				if pw, known := x.devices[c.Value]; known && (x == u || o.trustAny) && (pw == x.password || o.trustKept) {
					twoFactor = false
				}
			}
		}
		if ok && twoFactor {
			half[sid] = u
		} else if ok {
			sids[sid] = u
		}
		mu.Unlock()
		if !ok {
			page(w, "<p>Wrong details.</p>"+loginForm)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, Path: "/", HttpOnly: true}) //nolint:gosec // a test app
		if twoFactor {
			http.Redirect(w, r, "/login/code", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	})
	// signIn gives the browser a new session for u (mu held), or keeps the
	// one it had before the code.
	signIn := func(w http.ResponseWriter, old string, u *enrollUser) {
		delete(half, old)
		sid := old
		if !o.keepSID {
			sid = sessionID()
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, Path: "/", HttpOnly: true}) //nolint:gosec // a test app
		}
		sids[sid] = u
	}
	tokens := map[string]*enrollUser{}
	mux.HandleFunc("POST /api/login", func(w http.ResponseWriter, r *http.Request) {
		var f struct{ Email, Password string }
		_ = json.NewDecoder(r.Body).Decode(&f)
		mu.Lock()
		defer mu.Unlock()
		u := users[f.Email]
		if u == nil || u.password != f.Password || (u.secret != nil && !o.apiLogin) {
			http.Error(w, `{"error":"refused"}`, http.StatusUnauthorized)
			return
		}
		tok := sessionID()
		tokens[tok] = u
		fmt.Fprintf(w, `{"access_token":%q}`, tok)
	})
	// early gives the token before the code, to the sign-in's own page.
	mux.HandleFunc("GET /api/early", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if c, err := r.Cookie("sid"); err == nil && o.earlyToken && half[c.Value] != nil {
			tok := sessionID()
			tokens[tok] = half[c.Value]
			fmt.Fprintf(w, `{"access_token":%q}`, tok)
			return
		}
		http.Error(w, `{}`, http.StatusUnauthorized)
	})
	mux.HandleFunc("GET /api/me", func(w http.ResponseWriter, r *http.Request) {
		u, _ := signedIn(r)
		mu.Lock()
		defer mu.Unlock()
		if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
			u = tokens[tok]
		}
		if name, pw, ok := r.BasicAuth(); ok && o.basic && users[name] != nil && users[name].password == pw {
			u = users[name]
		}
		if u == nil {
			http.Error(w, `{"error":"sign in"}`, http.StatusUnauthorized)
			return
		}
		fmt.Fprintf(w, `{"email":%q,"plan":"free"}`, u.email)
	})
	links := map[string]*enrollUser{}
	magicForm := `<h1>Sign in by email</h1><form method="post" action="/login/magic"><label>Email <input name="email" type="email"></label><button>Email me a sign-in link</button></form>`
	mux.HandleFunc("GET /login/magic", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		u := links[r.URL.Query().Get("t")]
		if u == nil {
			page(w, magicForm)
			return
		}
		delete(links, r.URL.Query().Get("t"))
		sid := sessionID()
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, Path: "/", HttpOnly: true}) //nolint:gosec // a test app
		if u.secret != nil && !o.magic {
			half[sid] = u
			http.Redirect(w, r, "/login/code", http.StatusSeeOther)
			return
		}
		sids[sid] = u
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	})
	mux.HandleFunc("POST /login/magic", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		u, tok := users[r.FormValue("email")], sessionID()
		links[tok] = u
		mu.Unlock()
		if u != nil {
			mailTo(t, box, u.email, "Your sign-in link", `<p><a href="`+srv.URL+`/login/magic?t=`+tok+`">Sign in</a></p>`)
		}
		page(w, "<p>Check your email for a link to sign in.</p>")
	})
	mux.HandleFunc("GET /login/code", func(w http.ResponseWriter, r *http.Request) {
		f := codeForm
		if o.userParam {
			mu.Lock()
			if c, err := r.Cookie("sid"); err == nil && half[c.Value] != nil {
				f = strings.Replace(f, "<label>", `<input type="hidden" name="user" value="`+half[c.Value].email+`"><label>`, 1)
			}
			mu.Unlock()
		}
		if o.earlyToken {
			f += `<script>fetch('/api/early').then(r => r.json())</script>`
		}
		page(w, f)
	})
	mux.HandleFunc("GET /login/recovery", func(w http.ResponseWriter, _ *http.Request) { page(w, recoveryForm) })
	mux.HandleFunc("POST /login/recovery", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("sid")
		mu.Lock()
		var u *enrollUser
		if err == nil {
			u = half[c.Value]
		}
		code := r.FormValue("recovery_code")
		used, known := false, false
		if u != nil {
			used, known = u.recovery[code]
		}
		ok := known && (!used || o.reRecovery)
		if ok {
			u.recovery[code] = true
			signIn(w, c.Value, u)
		}
		mu.Unlock()
		if !ok {
			page(w, "<p>Wrong code.</p>"+recoveryForm)
			return
		}
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	})
	mux.HandleFunc("POST /login/code", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("sid")
		mu.Lock()
		var u *enrollUser
		if err == nil {
			u = half[c.Value]
		}
		var ok bool
		_ = r.ParseForm()
		addr := r.Header.Get("X-Forwarded-For")
		if u != nil {
			addr += " " + u.email
		}
		named := r.PostForm.Get("user")
		switch {
		case u != nil && o.noCode && !r.PostForm.Has("code"):
			ok = true
		case u != nil && o.addressLimit:
			u.wrong = byAddress[addr]
			ok = loginCode(u, r.FormValue("code"))
			byAddress[addr] = u.wrong
		case u != nil && o.raceLimit:
			// The count is read, the code checked, then the count raised.
			snap := *u
			ok = loginCode(&snap, r.FormValue("code"))
			if ok {
				u.wrong, u.lastStep = 0, snap.lastStep
				break
			}
			mu.Unlock()
			time.Sleep(500 * time.Millisecond)
			mu.Lock()
			u.wrong++
		case u != nil && o.race:
			// Checked on a copy, recorded after a pause.
			snap := *u
			snap.recovery = maps.Clone(u.recovery)
			ok = loginCode(&snap, r.FormValue("code"))
			mu.Unlock()
			time.Sleep(150 * time.Millisecond)
			mu.Lock()
			u.lastStep, u.wrong = max(u.lastStep, snap.lastStep), snap.wrong
			for k, used := range snap.recovery {
				u.recovery[k] = u.recovery[k] || used
			}
		default:
			ok = u != nil && loginCode(u, r.FormValue("code"))
		}
		if ok {
			if x := users[named]; o.userParam && x != nil {
				u = x
			}
			if r.PostForm.Get("remember") != "" {
				tok := sessionID()
				if u.devices == nil {
					u.devices = map[string]string{}
				}
				u.devices[tok] = u.password
				http.SetCookie(w, &http.Cookie{Name: "device", Value: tok, Path: "/", HttpOnly: true}) //nolint:gosec // a test app
			}
			signIn(w, c.Value, u)
		}
		held := o.growingDelay && !o.quietDelay && u != nil && !ok && u.hold != 1<<u.wrong-1
		mu.Unlock()
		if held {
			page(w, "<p>Too many invalid codes, you can try again in a while.</p>"+codeForm)
			return
		}
		if !ok {
			page(w, "<p>Wrong code.</p>"+codeForm)
			return
		}
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /account", func(w http.ResponseWriter, r *http.Request) {
		u, _ := signedIn(r)
		if u == nil {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		nonce := ""
		if o.nonces {
			nonce = `<input type="hidden" name="nonce" value="` + sessionID() + `"><p>Page ` + sessionID() + `</p>`
		}
		page(w, `<h1>Your account</h1><p>Signed in as `+u.email+`.</p>`+nonce+`<nav><a href="/account/security">Security</a></nav>`)
	})
	setup := func(u *enrollUser) string {
		mu.Lock()
		if u.pending == nil {
			u.pending = make([]byte, map[bool]int{true: 10, false: 20}[o.weak])
			_, _ = rand.Read(u.pending)
		}
		secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(u.pending)
		mu.Unlock()
		uri := "otpauth://totp/Vault:" + url.PathEscape(u.email) + "?secret=" + secret + "&issuer=Vault"
		if o.sha256 {
			uri += "&algorithm=SHA256&digits=8"
		}
		grouped := strings.TrimSpace(regroup(secret))
		qrSrc := func(uri string) string {
			if o.leakQR {
				return qrHost + "/qr?data=" + url.QueryEscape(uri)
			}
			return qrPNG(t, uri)
		}
		manual := `<p>Can't scan it? Enter this key in your app: <code>` + grouped + `</code></p>`
		if o.hidden {
			manual = `<p><a href="#" id="cant" onclick="document.getElementById('key').hidden = false; return false;">Can't scan it?</a></p>` +
				`<p id="key" hidden>Your setup key: <code>` + grouped + `</code></p>`
		}
		if o.qrOnly {
			manual = ""
		}
		return `<h2>Set up your authenticator app</h2><p>Scan this QR code with your authenticator app.</p>` +
			`<img src="` + qrSrc(uri) + `" width="200" height="200" alt="QR code">` + manual +
			`<form method="post" action="/account/security/totp"><label>Code from the app <input name="otp" inputmode="numeric" maxlength="8"></label>` +
			`<button>Verify and enable</button></form>`
	}
	mux.HandleFunc("GET /account/security", func(w http.ResponseWriter, r *http.Request) {
		u, sid := signedIn(r)
		if u == nil {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		if u.secret != nil {
			body := `<h1>Security</h1><p>Two-factor authentication is on.</p>`
			if o.showAgain {
				body += `<p>Your key: <code>` + regroup(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(u.secret)) + `</code></p>`
			}
			pw := `<label>Password <input type="password" name="password"></label>`
			if o.easyDisable {
				pw = ""
			}
			label := "Disable two-factor authentication"
			if o.plainDelete {
				label = "Delete"
				body = `<h1>Security</h1><section><h2>Password</h2><p>Last changed today.</p><a href="/account/password">Update</a></section><section><h2>Authenticator app</h2><p>yawast, added today.</p>`
			}
			body += `<form method="post" action="/account/security/disable">` + pw + `<button>` + label + `</button></form>`
			if o.plainDelete {
				body += `</section>`
			}
			if o.recovery && !o.recoveryApart {
				body += `<section><h2>Recovery codes</h2><form method="post" action="/account/security/renew"><button>Generate new recovery codes</button></form></section>`
			}
			if o.recoveryApart {
				body += `<section><h2>Backup codes</h2><p>Codes to sign in with if you lose your phone.</p><form method="post" action="/account/security/backup"><button>Generate backup codes</button></form></section>`
			}
			page(w, body)
			return
		}
		switch {
		case o.checkbox:
			page(w, `<h1>Security</h1><label><input type="checkbox" id="totp" onchange="document.getElementById('setup').hidden = !this.checked"> Enable TOTP (authenticator app)</label>`+
				`<div id="setup" hidden>`+setup(u)+`</div>`)
		default:
			page(w, `<h1>Security</h1><p>Two-factor authentication is off.</p><form method="post" action="/account/security/start"><button>Enable two-factor authentication</button></form>`)
		}
		_ = sid
	})
	mux.HandleFunc("POST /account/security/disable", func(w http.ResponseWriter, r *http.Request) {
		u, _ := signedIn(r)
		if u == nil {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		_ = r.ParseForm()
		mu.Lock()
		ok := o.easyDisable || o.uncheckedOff || r.PostForm.Get("password") == u.password
		if ok {
			u.secret = nil
		}
		mu.Unlock()
		if !ok {
			page(w, `<p>Wrong password.</p>`)
			return
		}
		page(w, `<h1>Security</h1><p>Two-factor authentication is off.</p>`)
	})
	mux.HandleFunc("POST /account/security/renew", func(w http.ResponseWriter, r *http.Request) {
		u, _ := signedIn(r)
		if u == nil {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if !o.oldCodes {
			u.recovery = map[string]bool{}
		}
		body := `<h1>Recovery codes</h1><p>Keep these recovery codes somewhere safe. The old ones no longer work.</p><ul>`
		for range 8 {
			c := sessionID()[:5] + "-" + sessionID()[:5]
			u.recovery[c] = false
			body += "<li>" + c + "</li>"
		}
		page(w, body+"</ul>")
	})
	mux.HandleFunc("POST /account/security/backup", func(w http.ResponseWriter, r *http.Request) {
		u, _ := signedIn(r)
		if u == nil {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		_ = r.ParseForm()
		mu.Lock()
		ok := u.secret != nil && r.PostForm.Get("otp") != "" && valid(key(u), r.PostForm.Get("otp"))
		var codes []string
		if ok {
			u.recovery = map[string]bool{}
			for range 10 {
				c := sessionID()[:4] + "-" + sessionID()[:4]
				u.recovery[c] = false
				codes = append(codes, c)
			}
		}
		mu.Unlock()
		if !ok {
			page(w, `<h1>Confirm it's you</h1><form method="post" action="/account/security/backup"><label>Code from your app <input name="otp" inputmode="numeric" maxlength="6"></label><button>Continue</button></form>`)
			return
		}
		body := `<h1>Backup codes</h1><p>Keep these backup codes somewhere safe; each works once.</p><ul>`
		for _, c := range codes {
			body += "<li>" + c + "</li>"
		}
		page(w, body+`</ul><a href="/account/security">Done</a>`)
	})
	mux.HandleFunc("POST /account/security/start", func(w http.ResponseWriter, r *http.Request) {
		u, sid := signedIn(r)
		if u == nil {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		_ = r.ParseForm()
		mu.Lock()
		if o.password && r.PostForm.Get("password") != "" && r.PostForm.Get("password") == u.password {
			reauthed[sid] = true
		}
		need := o.password && !reauthed[sid]
		mu.Unlock()
		if need {
			page(w, `<h1>Confirm your password</h1><form method="post" action="/account/security/start"><label>Password <input type="password" name="password"></label><button>Confirm</button></form>`)
			return
		}
		page(w, setup(u))
	})
	mux.HandleFunc("POST /account/security/totp", func(w http.ResponseWriter, r *http.Request) {
		u, sid := signedIn(r)
		if u == nil {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		mu.Lock()
		ok := u.pending != nil && valid(totp.Key{Secret: u.pending, Digits: map[bool]int{true: 8, false: 6}[o.sha256], Period: 30 * time.Second,
			Algo: map[bool]string{true: "SHA256", false: "SHA1"}[o.sha256]}, r.FormValue("otp"))
		if o.unverified && u.pending != nil {
			ok = true
		}
		var codes []string
		if ok {
			if !o.keepSessions {
				for k, x := range sids {
					if x == u && k != sid {
						delete(sids, k)
					}
				}
			}
			u.secret, u.pending = u.pending, nil
			u.lastStep = totp.Now().Unix() / 30
			u.recovery = map[string]bool{}
			for range 8 {
				c := sessionID()[:5] + "-" + sessionID()[:5]
				u.recovery[c] = false
				codes = append(codes, c)
			}
		}
		mu.Unlock()
		if !ok {
			page(w, "<p>That code didn't work.</p>"+setup(u))
			return
		}
		body := `<h1>Security</h1><p>Two-factor authentication is enabled.</p>`
		if o.recovery && !o.recoveryApart {
			body += `<h2>Recovery codes</h2><p>Keep these somewhere safe. Each works once.</p><ul>`
			for _, c := range codes {
				body += "<li>" + c + "</li>"
			}
			body += "</ul>"
		}
		page(w, body)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, func() []*enrollUser {
		mu.Lock()
		defer mu.Unlock()
		var out []*enrollUser
		for _, u := range users {
			out = append(out, u)
		}
		return out
	}
}

func regroup(s string) string {
	var b strings.Builder
	for i, r := range s {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func TestEnrollTOTP(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	for _, tt := range []struct {
		name string
		o    enrollOpts
	}{
		{"a button, a QR code, and the key", enrollOpts{recovery: true}},
		{"the password first", enrollOpts{password: true}},
		{"the key behind \"Can't scan it?\"", enrollOpts{hidden: true}},
		{"only a QR code", enrollOpts{qrOnly: true}},
		{"a checkbox", enrollOpts{checkbox: true}},
		{"SHA256 and 8 digits", enrollOpts{sha256: true, qrOnly: true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			box, port := mailLab(t)
			srv, users := enrollApp(t, box, tt.o)
			cfg := &authcfg.Inbox{Address: "scan@example.com", Wait: 10 * time.Second,
				IMAP: &authcfg.MailServer{Host: "127.0.0.1", Port: port, User: "scan@example.com", Password: authcfg.NewSecret("inbox-pass-1"), TLS: authcfg.MailTLSNone}}
			in, err := inbox.New(cfg, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(in.Close)
			accounts := &authcfg.Config{Inbox: cfg, Register: &authcfg.Register{TOTP: true}}
			rep := enginetest.RunWith(t, srv.URL+"/", engine.Passive, engine.Settings{Browsers: passkeyPool(t), Auth: accounts, Inbox: in},
				recon.Root{}, auth.Login{})
			us := users()
			if len(us) != 1 || us[0].secret == nil || len(accounts.Accounts) != 1 || accounts.Accounts[0].Form.TOTP == nil {
				t.Fatalf("not enrolled\nnotes: %s", notes(rep))
			}
			if !strings.Contains(notes(rep), "signed in with its code") {
				t.Errorf("notes: %s", notes(rep))
			}
			s := enginetest.Observations(rep, "auth.session")
			if len(s) != 1 || s[0].Data["second_factor"] != "totp" {
				t.Errorf("session %v", s)
			}
			if tt.o.recovery && len(accounts.Accounts[0].Recovery) != 8 {
				t.Errorf("recovery codes %d", len(accounts.Accounts[0].Recovery))
			}
		})
	}
}

// mailTo puts an email to address into box.
func mailTo(t *testing.T, box *imapmemserver.User, to, subject, body string) {
	t.Helper()
	msg := "From: Vault <no-reply@vault.example>\r\nTo: " + to + "\r\nSubject: " + subject + "\r\nDate: " + time.Now().Format(time.RFC1123Z) +
		"\r\nContent-Type: text/html\r\n\r\n" + body + "\r\n"
	if _, err := box.Append("INBOX", literal{bytes.NewReader([]byte(msg)), int64(len(msg))}, &imap.AppendOptions{}); err != nil {
		t.Error(err)
	}
}

var totpRules = []string{"auth.totp.bypass", "auth.totp.code-reuse", "auth.totp.window", "auth.totp.no-lockout", "auth.totp.weak-secret",
	"auth.totp.secret-leaked", "auth.totp.recovery-reuse", "auth.totp.disable-without-reauth", "auth.totp.secret-shown-again",
	"auth.totp.reset-bypass"}

// totpRaceRules are found only where codes used one after the other are
// refused (not with reuse or reRecovery).
var totpRaceRules = []string{"auth.totp.code-race", "auth.totp.recovery-race"}

func TestTOTPChecks(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	all := enrollOpts{recovery: true, bypass: true, reuse: true, wide: true, noLockout: true, reRecovery: true, easyDisable: true,
		weak: true, leakQR: true, showAgain: true, reset: true, resetSignsIn: true}
	for _, tt := range []struct {
		name string
		o    enrollOpts
		want []string
	}{
		{"a sound second factor", enrollOpts{recovery: true, reset: true}, nil},
		{"codes checked, then recorded", enrollOpts{recovery: true, reset: true, race: true}, totpRaceRules},
		{"a reset that asks for the code", enrollOpts{recovery: true, reset: true, resetCode: true}, nil},
		{"a reset turns it off", enrollOpts{recovery: true, reset: true, resetOff: true}, []string{"auth.totp.reset-bypass"}},
		{"every flaw", all, totpRules},
		{"other shapes: backup codes apart, a recovery page, a plain Delete, nonces",
			enrollOpts{recovery: true, recoveryApart: true, recoveryLink: true, plainDelete: true, nonces: true,
				bypass: true, reRecovery: true, easyDisable: true, noLockout: true},
			[]string{"auth.totp.bypass", "auth.totp.no-lockout", "auth.totp.recovery-reuse", "auth.totp.disable-without-reauth"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			box, port := mailLab(t)
			srv, _ := enrollApp(t, box, tt.o)
			cfg := &authcfg.Inbox{Address: "scan@example.com", Wait: 10 * time.Second,
				IMAP: &authcfg.MailServer{Host: "127.0.0.1", Port: port, User: "scan@example.com", Password: authcfg.NewSecret("inbox-pass-1"), TLS: authcfg.MailTLSNone}}
			in, err := inbox.New(cfg, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(in.Close)
			accounts := &authcfg.Config{Inbox: cfg, Register: &authcfg.Register{TOTP: true}}
			rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{Browsers: passkeyPool(t), Auth: accounts, Inbox: in},
				recon.Root{}, auth.Login{}, auth.MFABypass{}, auth.TOTPChecks{})
			var got []string
			for _, r := range append(slices.Clone(totpRules), totpRaceRules...) {
				if len(enginetest.Find(rep, r)) > 0 {
					got = append(got, r)
				}
			}
			if strings.Join(got, ",") != strings.Join(tt.want, ",") {
				t.Errorf("findings %v\nwant %v\nnotes: %s", got, tt.want, notes(rep))
			}
			if tt.o.reset && strings.Contains(notes(rep), "two-factor authentication on not tested") {
				t.Errorf("the reset wasn't tested: %s", notes(rep))
			}
		})
	}
}

// mfaRules are the second factor's rules besides totpRules and
// totpRaceRules.
var mfaRules = []string{"auth.mfa.code-not-checked", "auth.mfa.session-not-rotated", "auth.totp.old-recovery-codes",
	"auth.mfa.other-way-in", "auth.mfa.trust-other-account", "auth.mfa.trust-kept", "auth.mfa.other-account",
	"auth.mfa.change-before-code", "auth.mfa.setup-no-reauth", "auth.totp.setup-unverified", "auth.mfa.sessions-kept",
	"auth.mfa.limit-bypass"}

// Each flaw around the code step alone, on an app sound otherwise; and
// nothing on the sound app.
func TestMFAFlaws(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	sound := enrollOpts{password: true, recovery: true, reset: true}
	for _, tt := range []struct {
		name string
		flaw func(*enrollOpts)
		want []string // rules, with a finding's key after a space
	}{
		{"sound", func(*enrollOpts) {}, nil},
		{"any code", func(o *enrollOpts) { o.anyCode = true }, []string{"auth.mfa.code-not-checked wrong"}},
		{"no code, and any code of another account's", func(o *enrollOpts) { o.noCode, o.otherCode = true, true },
			[]string{"auth.mfa.code-not-checked changed", "auth.mfa.other-account code"}},
		{"the account named, the session ID and the old codes kept", func(o *enrollOpts) { o.userParam, o.keepSID, o.oldCodes = true, true, true },
			[]string{"auth.mfa.session-not-rotated ", "auth.totp.old-recovery-codes ", "auth.mfa.other-account user"}},
		{"setting up", func(o *enrollOpts) { o.password, o.unverified, o.keepSessions = false, true, true },
			[]string{"auth.mfa.setup-no-reauth ", "auth.totp.setup-unverified ", "auth.mfa.sessions-kept "}},
		{"turned off before the code", func(o *enrollOpts) { o.earlyChange = true }, []string{"auth.totp.bypass ", "auth.mfa.change-before-code disable"}},
		{"a password asked for and not checked", func(o *enrollOpts) { o.uncheckedOff, o.noLockout = true, true },
			[]string{"auth.totp.no-lockout ", "auth.totp.disable-without-reauth "}},
		// Without recovery codes, whose race leaves the delay running: the
		// wrong codes start from none, and the right one after them comes
		// just as a delay has run out.
		{"a delay that grows", func(o *enrollOpts) { o.growingDelay, o.recovery, o.reset = true, false, false }, nil},
		{"a delay that grows, unsaid", func(o *enrollOpts) {
			o.growingDelay, o.quietDelay, o.recovery, o.reset = true, true, false, false
		}, nil},
		{"a limit by address", func(o *enrollOpts) { o.addressLimit = true }, []string{"auth.mfa.limit-bypass address"}},
		{"a limit counted late", func(o *enrollOpts) { o.raceLimit = true }, []string{"auth.mfa.limit-bypass together"}},
		{"HTTP Basic, an API's sign-in, and an emailed link", func(o *enrollOpts) { o.basic, o.apiLogin, o.magic = true, true, true },
			[]string{"auth.mfa.other-way-in api", "auth.mfa.other-way-in basic", "auth.mfa.other-way-in email-link"}},
		{"a token before the code", func(o *enrollOpts) { o.earlyToken = true }, []string{"auth.totp.bypass "}},
		{"remembered devices", func(o *enrollOpts) { o.trustAny, o.trustKept = true, true },
			[]string{"auth.mfa.trust-other-account ", "auth.mfa.trust-kept "}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			o := sound
			tt.flaw(&o)
			box, port := mailLab(t)
			srv, _ := enrollApp(t, box, o)
			cfg := &authcfg.Inbox{Address: "scan@example.com", Wait: 10 * time.Second,
				IMAP: &authcfg.MailServer{Host: "127.0.0.1", Port: port, User: "scan@example.com", Password: authcfg.NewSecret("inbox-pass-1"), TLS: authcfg.MailTLSNone}}
			in, err := inbox.New(cfg, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(in.Close)
			accounts := &authcfg.Config{Inbox: cfg, Register: &authcfg.Register{TOTP: true}}
			rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{Browsers: passkeyPool(t), Auth: accounts, Inbox: in},
				recon.Root{}, auth.Login{}, auth.MFABypass{}, auth.TOTPChecks{})
			var got []string
			for _, r := range slices.Concat(mfaRules, totpRules, totpRaceRules) {
				for _, f := range enginetest.Find(rep, r) {
					got = append(got, r+" "+f.Key)
				}
			}
			want := slices.Clone(tt.want)
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("findings %q\nwant %q\nnotes: %s", got, want, notes(rep))
			}
			if strings.Contains(notes(rep), "second account not done") {
				t.Errorf("notes: %s", notes(rep))
			}
		})
	}
}
