package auth

import (
	"bytes"
	"context"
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
func enrollTOTP(ctx context.Context, env *engine.Env, pool *browser.Pool, acct *auth.Account, configured string) string {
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
	site := env.Target.Hostname()
	tab.SetScope(func(host string) bool { return strings.EqualFold(host, site) })
	visited := map[string]bool{}
	password := ""
	if acct.Form != nil {
		password = acct.Form.Password.Value()
	}
	passwordGiven := 0
	var tried []string // secrets whose code was refused
	actions := map[string]int{}
	reread := map[string]bool{} // pages read again after a wait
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
			if err := tab.SubmitTOTP(ctx, code, "yawast"); err != nil {
				return "entering the code failed (" + err.Error() + ")"
			}
			env.Log.Debug("totp enrollment: code entered", "page", currentURL(tab))
			after, _ := tab.FindTOTPSetup()
			text := tab.Text(4000)
			if !after.Code || enrolledWords.MatchString(text) {
				acct.Form.TOTP = ptr(auth.NewSecret(k.raw))
				env.HTTP.AddSecrets(k.raw)
				acct.Recovery = after.Recovery
				// Recovery codes on a page of their own, a step on.
				if len(acct.Recovery) == 0 {
					acct.Recovery = s.Recovery
				}
				env.HTTP.AddSecrets(acct.Recovery...)
				return ""
			}
			tried = append(tried, k.raw)
		case len(keys) > 0 && s.Action != "" && actions[s.Action] < 2:
			// The key is shown and the code is asked for a step on.
			actions[s.Action]++
			tab.TOTPGo(ctx)
		case s.Password && password != "" && passwordGiven < 2:
			passwordGiven++
			if err := tab.SubmitTOTP(ctx, password, ""); err != nil {
				return "giving the password again failed (" + err.Error() + ")"
			}
		case len(keys) == 0 && s.Reveal != "" && actions["reveal:"+s.Reveal] < 1:
			actions["reveal:"+s.Reveal]++
			tab.TOTPReveal(ctx)
		case s.Action != "" && actions[s.Action] < 2:
			actions[s.Action]++
			tab.TOTPGo(ctx)
		case !reread[currentURL(tab)]:
			// Nothing here yet: a single-page app may still be drawing it.
			reread[currentURL(tab)] = true
			ctrls, _ := browser.Evaluate[string](tab, `Array.from(document.querySelectorAll('button, a, [role=button]')).map(e => (e.tagName + ':' + (e.textContent || '').trim().slice(0, 40) + '|' + (e.getAttribute('aria-label') || '') + '|' + (e.getAttribute('href') || '') + '|' + (e.offsetWidth > 0))).join(' ;; ')`)
			env.Log.Debug("totp enrollment: nothing found yet", "page", currentURL(tab), "text", truncate(strings.Join(strings.Fields(tab.Text(800)), " "), 500), "controls", truncate(ctrls, 1500))
			select {
			case <-ctx.Done():
				return ctx.Err().Error()
			case <-time.After(2 * time.Second):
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
func decodeQR(png []byte) string {
	img, _, err := image.Decode(bytes.NewReader(png))
	if err != nil {
		return ""
	}
	bmp, err := gozxing.NewBinaryBitmapFromImage(img)
	if err != nil {
		return ""
	}
	res, err := qrcode.NewQRCodeReader().Decode(bmp, map[gozxing.DecodeHintType]any{gozxing.DecodeHintType_TRY_HARDER: true})
	if err != nil {
		return ""
	}
	return res.GetText()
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
	if problem := enrollTOTP(ctx, env, pool, acct, configured); problem != "" {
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
