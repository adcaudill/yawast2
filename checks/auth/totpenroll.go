package auth

import (
	"bytes"
	"context"
	"encoding/base32"
	"image"
	_ "image/png" // QR code screenshots
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/idle"
	"github.com/adcaudill/yawast2/internal/totp"
)

// totpPaths are tried for two-factor settings after the pages signing in
// led to and their links.
var totpPaths = []string{"/user/settings/security", "/settings/security", "/account/security", "/settings/user/security",
	"/my/account", "/mfa/setup", "/profile/two-factor", "/user/two-factor", "/settings/two_factor_authentication",
	"/profile/security", "/account/two-factor", "/wp-admin/profile.php", "/index.php?option=com_users&view=profile&layout=edit",
	"/settings/2fa", "/security", "/account", "/profile", "/settings"}

// maxEnrollSteps bounds the pages and controls one enrollment goes through.
const maxEnrollSteps = 16

// enrolledWords are what a page says when an authenticator was set up.
var enrolledWords = regexp.MustCompile(`(?i)(two.?factor|2fa|mfa|multi.?factor|authenticat\w*|totp|one.time password|verification)[^.\n]{0,60}(enabled|activated|set up|configured|turned on|added|is on|registered)|` +
	`(enabled|activated|set up|configured|turned on|added|registered)[^.\n]{0,40}(two.?factor|2fa|mfa|authenticator|totp)|recovery codes|backup codes|scratch (code|token)`)

// enrollTOTP sets up an authenticator app on acct, a registered account,
// in a browser context of its own: signed in, it finds the two-factor
// settings (configured, the pages signing in led to and their links, the
// usual paths), presses through to setting up an app (giving the password
// again if asked), reads the secret (an otpauth:// URI, the key shown to
// type in by hand, or the QR code), and enters the current code. On
// success acct carries the secret (and any recovery codes), and signs in
// with it from then on.
func enrollTOTP(ctx context.Context, env *engine.Env, pool *browser.Pool, acct *auth.Account, configured string, probe *enrollProbe) string {
	tab, err := pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return "the headless browser could not start (" + err.Error() + ")"
	}
	defer tab.Close()
	in, problem := signInTab(ctx, env, tab, acct)
	if problem != "" {
		return "signing in failed (" + problem + ")"
	}
	var queue []string
	if configured != "" {
		if u, err := env.Target.Parse(configured); err == nil {
			queue = append(queue, u.String())
		}
	} else {
		if in.landing != "" {
			queue = append(queue, in.landing)
		}
		queue = append(queue, env.Target.String())
		for _, p := range totpPaths {
			if u, err := env.Target.Parse(p); err == nil {
				queue = append(queue, u.String())
			}
		}
	}
	return enrollOn(ctx, env, tab, acct, queue, probe)
}

// enrollProbe has setting up an app tested on the way (the second factor's
// checks, on an account made for it).
type enrollProbe struct {
	// wrongFirst enters a wrong code before the right one; takenWrong is
	// asked then whether the site turned the second factor on with it.
	wrongFirst bool
	takenWrong func() bool
	unverified bool   // it did
	text       string // what the page said once it was set up
}

// enrollOn sets up an app on acct from the pages in queue, on a tab whose
// session is signed in (or, to test that, half signed in).
func enrollOn(ctx context.Context, env *engine.Env, tab *browser.Tab, acct *auth.Account, queue []string, probe *enrollProbe) string {
	site := env.Target.Hostname()
	tab.SetScope(func(host string) bool { return strings.EqualFold(host, site) })
	// Everything the pages send while setting up: a secret sent to another
	// site (a QR code drawn by a web service) is reported later.
	tap, err := tab.StartTap(nil)
	if err == nil {
		defer tap.Stop()
	}
	visited := map[string]bool{}
	password := ""
	if acct.Form != nil {
		password = acct.Form.Password.Value()
	}
	passwordGiven := 0
	var tried []string // secrets whose code was refused
	actions := map[string]int{}
	reread := map[string]bool{} // pages read again after a wait
	// settings is the page setting up started on (where its first control
	// was pressed): the page to come back to, to see the secret again or
	// to turn the app off.
	settings := ""
	here := func() string { u, _ := browser.Evaluate[string](tab, "location.href"); return u }
	started := func() {
		if settings == "" {
			settings = here()
		}
	}
	navigate := func() bool {
		for len(queue) > 0 {
			next := queue[0]
			queue = queue[1:]
			if visited[next] {
				continue
			}
			visited[next] = true
			if err := tab.Navigate(ctx, next); err == nil {
				return true
			}
		}
		return false
	}
	if !navigate() {
		return "no page to start from"
	}
	for step := 0; step < maxEnrollSteps && ctx.Err() == nil; step++ {
		s, err := tab.FindTOTPSetup()
		if err != nil {
			return "reading the page failed (" + err.Error() + ")"
		}
		keys := totpSecrets(ctx, tab, s, tried)
		env.Log.Debug("totp enrollment", "page", currentURL(tab), "uris", len(s.URIs), "keys", len(s.Keys), "qrs", s.QRs,
			"code", s.Code, "password", s.Password, "action", s.Action, "reveal", s.Reveal, "secrets", len(keys))
		switch {
		case len(keys) > 0 && s.Code:
			k := keys[0]
			code, err := currentCode(ctx, k.key)
			if err != nil {
				return err.Error()
			}
			env.Log.Debug("totp enrollment: entering the code", "secret_from", k.from)
			started() // the secret was on the first page reached
			setupPage := settings
			if probe != nil && probe.wrongFirst {
				probe.wrongFirst = false
				if err := tab.SubmitTOTP(ctx, wrongCodeFor(k.key), "yawast"); err != nil {
					return "entering a wrong code failed (" + err.Error() + ")"
				}
				if after, _ := tab.FindTOTPSetup(); !after.Code && probe.takenWrong() {
					probe.unverified = true
					acct.Form.TOTP = ptr(auth.NewSecret(k.raw))
					env.HTTP.AddSecrets(k.raw)
					acct.TOTPEnrollment = &auth.TOTPEnrollment{Page: setupPage, Reauth: passwordGiven > 0}
					return ""
				}
				// Refused, as it should be: from the start again, since the
				// page may show a new secret, or none.
				queue = append([]string{setupPage}, queue...)
				visited, actions, reread = map[string]bool{}, map[string]int{}, map[string]bool{}
				if !navigate() {
					return "the settings page didn't load again after a wrong code"
				}
				step = -1 // the wrong code's steps don't count
				continue
			}
			if err := tab.SubmitTOTP(ctx, code, "yawast"); err != nil {
				return "entering the code failed (" + err.Error() + ")"
			}
			env.Log.Debug("totp enrollment: code entered", "page", currentURL(tab))
			after, _ := tab.FindTOTPSetup()
			text := tab.Text(4000)
			if !after.Code || enrolledWords.MatchString(text) {
				acct.Form.TOTP = ptr(auth.NewSecret(k.raw))
				env.HTTP.AddSecrets(k.raw)
				acct.TOTPEnrollment = &auth.TOTPEnrollment{Page: setupPage, Reauth: passwordGiven > 0}
				if probe != nil {
					probe.text = text
				}
				if tap != nil {
					acct.TOTPEnrollment.SentTo = sentSecret(tap.Drain(), site, k.key)
				}
				acct.TOTPEnrollment.ShownAgain = shownAgain(ctx, tab, setupPage, k.key)
				acct.Recovery = notInSecret(after.Recovery, k.key)
				// Recovery codes on a page of their own, a step on.
				if len(acct.Recovery) == 0 {
					acct.Recovery = notInSecret(s.Recovery, k.key)
				}
				env.HTTP.AddSecrets(acct.Recovery...)
				// Recovery codes set up apart from the app (BookStack's,
				// Redmine's), from the settings page.
				if len(acct.Recovery) == 0 && setupPage != "" && tab.Navigate(ctx, setupPage) == nil {
					key := k.key
					acct.Recovery = notInSecret(tab.SetUpRecovery(ctx, func(ctx context.Context) (string, error) { return currentCode(ctx, key) }), k.key)
					env.Log.Debug("totp enrollment: recovery codes set up apart", "page", setupPage, "codes", len(acct.Recovery), "now", currentURL(tab))
					env.HTTP.AddSecrets(acct.Recovery...)
				}
				return ""
			}
			tried = append(tried, k.raw)
		case len(keys) > 0 && s.Action != "" && actions[s.Action] < 2:
			// The key is shown and the code is asked for a step on.
			actions[s.Action]++
			started()
			tab.TOTPGo(ctx)
		case s.Password && password != "" && passwordGiven < 2:
			passwordGiven++
			if err := tab.SubmitTOTP(ctx, password, ""); err != nil {
				return "giving the password again failed (" + err.Error() + ")"
			}
		case len(keys) == 0 && s.Reveal != "" && actions["reveal:"+s.Reveal] < 1:
			actions["reveal:"+s.Reveal]++
			started()
			tab.TOTPReveal(ctx)
		case s.Action != "" && actions[s.Action] < 2:
			actions[s.Action]++
			started()
			tab.TOTPGo(ctx)
		case !reread[currentURL(tab)]:
			// Nothing here yet: a single-page app may still be drawing it.
			reread[currentURL(tab)] = true
			ctrls, _ := browser.Evaluate[string](tab, `Array.from(document.querySelectorAll('button, a, [role=button]')).map(e => (e.tagName + ':' + (e.textContent || '').trim().slice(0, 40) + '|' + (e.getAttribute('aria-label') || '') + '|' + (e.getAttribute('href') || '') + '|' + (e.offsetWidth > 0))).join(' ;; ')`)
			env.Log.Debug("totp enrollment: nothing found yet", "page", currentURL(tab), "text", truncate(strings.Join(strings.Fields(tab.Text(800)), " "), 500), "controls", truncate(ctrls, 1500))
			if idle.Sleep(ctx, 2*time.Second, "the page") != nil {
				return ctx.Err().Error()
			}
			tab.Settle(ctx)
			step--
		default:
			for _, l := range s.Links {
				if !visited[l] && !slices.Contains(queue, l) {
					queue = append([]string{l}, queue...)
				}
			}
			if !navigate() {
				if len(tried) > 0 {
					return "the site refused the code for each secret yawast read"
				}
				return "no page to set up an authenticator app found (set register.totp_url)"
			}
		}
	}
	if len(tried) > 0 {
		return "the site refused the code for each secret yawast read"
	}
	return "setting up an authenticator app didn't finish within " + strconv.Itoa(maxEnrollSteps) + " steps"
}

type readKey struct {
	raw  string // as the site gave it: an otpauth:// URI, or base32
	key  totp.Key
	from string // uri, key, or qr
}

// totpSecrets returns the secrets the page shows, URIs first, then keys to
// type in, then QR codes (decoded only when there's nothing else), less
// those already refused.
func totpSecrets(ctx context.Context, tab *browser.Tab, s browser.TOTPSetup, refused []string) []readKey {
	var out []readKey
	add := func(raw, from string) {
		if slices.Contains(refused, raw) || slices.ContainsFunc(out, func(k readKey) bool { return k.raw == raw }) {
			return
		}
		if k, err := totp.Parse(raw); err == nil {
			out = append(out, readKey{raw: raw, key: k, from: from})
		}
	}
	for _, u := range s.URIs {
		add(u, "uri")
	}
	for _, k := range s.Keys {
		add(k, "key")
	}
	if len(out) == 0 {
		for i := range s.QRs {
			if img, err := tab.QRImage(ctx, i); err == nil {
				if text := decodeQR(img); strings.HasPrefix(strings.ToLower(text), "otpauth://") {
					add(text, "qr")
				}
			}
		}
	}
	return out
}

// decodeQR reads a QR code in a PNG picture, or "".
//
// The decoder misses about one clean code in fourteen, by its content: it
// finds the corners a little off, and reads the modules between. So a
// picture it can't read is read again as a code drawn straight (its grid
// taken from its edges, which reads every one of those), then turned by
// quarters, for a code with something drawn on or around it. A code's
// error correction refuses a wrong reading.
func decodeQR(png []byte) string {
	img, _, err := image.Decode(bytes.NewReader(png))
	if err != nil {
		return ""
	}
	read := func(img image.Image, hint gozxing.DecodeHintType) string {
		bmp, err := gozxing.NewBinaryBitmapFromImage(img)
		if err != nil {
			return ""
		}
		res, err := qrcode.NewQRCodeReader().Decode(bmp, map[gozxing.DecodeHintType]any{hint: true})
		if err != nil {
			return ""
		}
		return res.GetText()
	}
	if s := read(img, gozxing.DecodeHintType_TRY_HARDER); s != "" {
		return s
	}
	if s := read(img, gozxing.DecodeHintType_PURE_BARCODE); s != "" {
		return s
	}
	for range 3 {
		img = quarterTurn(img)
		if s := read(img, gozxing.DecodeHintType_TRY_HARDER); s != "" {
			return s
		}
	}
	return ""
}

// quarterTurn is img turned a quarter clockwise, in gray.
func quarterTurn(img image.Image) image.Image {
	b := img.Bounds()
	out := image.NewGray(image.Rect(0, 0, b.Dy(), b.Dx()))
	for y := range b.Dy() {
		for x := range b.Dx() {
			out.Set(b.Dy()-1-y, x, img.At(b.Min.X+x, b.Min.Y+y))
		}
	}
	return out
}

func currentURL(tab *browser.Tab) string {
	u, _ := browser.Evaluate[string](tab, "location.href")
	if pu, err := url.Parse(u); err == nil {
		return pu.Path
	}
	return u
}

func ptr[T any](v T) *T { return &v }

// enrollAndCheck sets up an authenticator app on acct and signs in with
// it, noting what happened; an account whose app didn't take signs in as
// before.
func enrollAndCheck(ctx context.Context, env *engine.Env, pool *browser.Pool, acct *auth.Account, configured string) {
	if problem := enrollTOTP(ctx, env, pool, acct, configured, nil); problem != "" {
		env.Note("setting up an authenticator app on " + acct.Name + " failed: " + problem)
		return
	}
	in, problem := signInAccount(ctx, env, acct, signInApart)
	switch {
	case problem != "":
		env.Note("an authenticator app was set up on " + acct.Name + ", but signing in with it failed (" + problem + ")")
		acct.Form.TOTP = nil
	case !in.codeSent:
		env.Note("an authenticator app was set up on " + acct.Name + ", but signing in didn't ask for its code")
	default:
		recovery := ""
		if n := len(acct.Recovery); n > 0 {
			recovery = ", and " + strconv.Itoa(n) + " recovery codes kept"
		}
		env.Note("set up an authenticator app on " + acct.Name + " and signed in with its code" + recovery)
	}
}

// sentSecret returns the other hosts a request sent the secret to (in its
// URL or body, as base32 or in an otpauth:// URI).
func sentSecret(out []browser.Outbound, site string, k totp.Key) []string {
	b32 := strings.TrimRight(base32.StdEncoding.EncodeToString(k.Secret), "=")
	var hosts []string
	for _, o := range out {
		u, err := url.Parse(o.URL)
		if err != nil || strings.EqualFold(u.Hostname(), site) || slices.Contains(hosts, u.Hostname()) {
			continue
		}
		decoded, _ := url.QueryUnescape(o.URL)
		if strings.Contains(strings.ToUpper(decoded), b32) || strings.Contains(strings.ToUpper(string(o.Body)), b32) {
			hosts = append(hosts, u.Hostname())
		}
	}
	return hosts
}

// shownAgain loads page again, set up, and returns it if it still shows
// the secret.
func shownAgain(ctx context.Context, tab *browser.Tab, page string, k totp.Key) string {
	if page == "" || tab.Navigate(ctx, page) != nil {
		return ""
	}
	s, err := tab.FindTOTPSetup()
	if err != nil {
		return ""
	}
	for _, raw := range append(s.URIs, s.Keys...) {
		if got, err := totp.Parse(raw); err == nil && bytes.Equal(got.Secret, k.Secret) {
			return page
		}
	}
	return ""
}

// notInSecret drops codes that are part of the secret (a key shown in
// groups can look like a scratch code).
func notInSecret(codes []string, k totp.Key) []string {
	b32 := strings.TrimRight(base32.StdEncoding.EncodeToString(k.Secret), "=")
	return slices.DeleteFunc(slices.Clone(codes), func(c string) bool {
		return strings.Contains(b32, strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(c)))
	})
}
