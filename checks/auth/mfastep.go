package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"
	"mime"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/totp"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const (
	ruleCodeNotChecked = "auth.mfa.code-not-checked"
	ruleNotRotated     = "auth.mfa.session-not-rotated"
	ruleLimitBypass    = "auth.mfa.limit-bypass" //nolint:gosec // a rule ID, not a credential
	ruleOldRecovery    = "auth.totp.old-recovery-codes"
)

// randomDigits is a random code of n digits.
func randomDigits(n int) string {
	v, _ := rand.Int(rand.Reader, new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(n)), nil))
	return fmt.Sprintf("%0*d", n, v.Int64())
}

// wrongCodeFor is a code k's app shows at no time near now.
func wrongCodeFor(k totp.Key) string {
	step := k.Step(totp.Now())
	for {
		c := randomDigits(k.Digits)
		near := false
		for d := int64(-12); d <= 12; d++ {
			near = near || k.Code(step+d) == c
		}
		if !near {
			return c
		}
	}
}

// testWrongCode enters one wrong code. A site that signs in with it
// doesn't check codes at all, and the tests of which codes it takes say
// nothing more. It reports whether it did.
func (t *totpTester) testWrongCode(ctx context.Context) bool {
	if t.o == nil {
		return false
	}
	if _, problem := t.signIn(ctx, func(context.Context) (string, error) { return t.wrong(), nil }); problem != "" {
		return false
	}
	t.emit(ruleCodeNotChecked, "wrong", map[string]string{"sent": "a wrong code",
		"how": "a random code, not the authenticator's, signed in: the site asks for a code and takes any"})
	return true
}

// testRotation signs in with the right code, and then tries the cookies
// the browser had at the code prompt, refused until then: signed in now,
// the session ID from before the second factor is the signed-in one. The
// same sign-in has the site remember the device, where it offers to: a
// sign-in with a code waits for a fresh one, so none is spent apart.
func (t *totpTester) testRotation(ctx context.Context, full *signedIn) {
	if t.o == nil {
		return
	}
	tab, err := t.pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return
	}
	defer tab.Close()
	var before *httpx.Session
	ticked := false
	_, problem := signInWith(withCode(ctx, func(ctx context.Context) (string, error) {
		if c, _, err := tab.Cookies(t.env.Target); err == nil && c != "" {
			s := &httpx.Session{Cookie: c, Secrets: cookieValues(c)}
			if ex, err := t.o.get(ctx, t.env, s); err == nil && !t.o.isSignedIn(ex) {
				before = s
			}
		}
		code, err := t.code(ctx)
		// Last: a page may draw its prompt again while a fresh code is
		// waited for.
		ticked = tab.TrustDevice()
		return code, err
	}), t.env, tab, t.acct, t.acct.User(), t.acct.Password(), false)
	if problem != "" {
		return
	}
	if ticked {
		t.keepTrust(ctx, tab, full)
	}
	if before == nil {
		return
	}
	ex, err := t.o.get(ctx, t.env, before)
	if err != nil || !t.o.isSignedIn(ex) {
		return
	}
	ev := ex.Evidence()
	ev.Data = map[string]string{"account": t.acct.Name, "checked_at": t.o.url,
		"how": "the cookies the browser had at the code prompt, refused until the code was entered, were signed in after it"}
	t.env.Emit(finding.Finding{RuleID: ruleNotRotated, Confidence: finding.ConfidenceCertain, Location: t.location(), Evidence: ev})
}

// codeEdit is a change to a request that submits a code.
type codeEdit struct{ key, what string }

var codeEdits = []codeEdit{
	{"missing", "no code at all (the field left out)"},
	{"empty", "an empty code"},
	{"null", "null for the code"},
	{"list", "an empty list for the code"},
}

// editCode returns body (of contentType) and rawURL with the code in them
// changed as key says, and whether that could be done.
func editCode(body []byte, rawURL, contentType, code, key string) ([]byte, string, bool) {
	mt, _, _ := mime.ParseMediaType(contentType)
	if strings.HasSuffix(mt, "json") {
		var doc any
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		if dec.Decode(&doc) != nil || !editJSON(doc, code, key) {
			return nil, "", false
		}
		b, err := json.Marshal(doc)
		return b, rawURL, err == nil
	}
	if key == "null" {
		return nil, "", false // a form has no null
	}
	if mt == "application/x-www-form-urlencoded" {
		if b, ok := editPairs(string(body), code, key); ok {
			return []byte(b), rawURL, true
		}
	}
	if u, err := url.Parse(rawURL); err == nil {
		if q, ok := editPairs(u.RawQuery, code, key); ok {
			u.RawQuery = q
			return body, u.String(), true
		}
	}
	return nil, "", false
}

func editPairs(s, code, key string) (string, bool) {
	var out []string
	found := false
	for _, p := range strings.Split(s, "&") {
		name, v, _ := strings.Cut(p, "=")
		if got, err := url.QueryUnescape(v); err != nil || got != code {
			out = append(out, p)
			continue
		}
		found = true
		switch key {
		case "empty":
			out = append(out, name+"=")
		case "list":
			out = append(out, name+"%5B%5D=")
		}
	}
	return strings.Join(out, "&"), found
}

func editJSON(v any, code, key string) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	for k, e := range m {
		if fmt.Sprint(e) == code {
			switch key {
			case "missing":
				delete(m, k)
			case "empty":
				m[k] = ""
			case "null":
				m[k] = nil
			case "list":
				m[k] = []any{}
			}
			return true
		}
		if editJSON(e, code, key) {
			return true
		}
	}
	return false
}

// testCodeStep sends the code prompt's own request without a code, and
// with an empty one, null, and an empty list, each from a sign-in of its
// own: one signed in after is a site that checks the code only when there
// is one, or compares it in a way those pass.
func (t *totpTester) testCodeStep(ctx context.Context) {
	if t.o == nil {
		return
	}
	for _, e := range codeEdits {
		if ctx.Err() != nil {
			return
		}
		t.room(ctx, 1)
		code := t.wrong()
		h := t.holdCode(ctx, code, false)
		if h == nil {
			return
		}
		body, u, ok := editCode(h.Body, h.URL, h.Header.Get("Content-Type"), code, e.key)
		if !ok || t.heldSignedIn(ctx, h) {
			continue
		}
		t.refused.Add(1)
		_, sessions, err := sendHeld(ctx, t.env, h, u, h.Cookie, body)
		if err != nil {
			continue
		}
		if ex := t.anySignedIn(ctx, sessions); ex != nil {
			ev := ex.Evidence()
			ev.Data = map[string]string{"account": t.acct.Name, "sent": e.what, "checked_at": t.o.url,
				"how": "at the code prompt, the request sent with " + e.what + " signed in"}
			t.env.Emit(finding.Finding{RuleID: ruleCodeNotChecked, Confidence: finding.ConfidenceCertain,
				Location: finding.Location{URL: h.URL, Method: h.Method}, Key: "changed", Evidence: ev})
			return
		}
	}
}

// heldSignedIn reports whether the session a request was held from is
// signed in already, without the code (auth.totp.bypass): what's sent next
// then shows nothing.
func (t *totpTester) heldSignedIn(ctx context.Context, h *browser.Held) bool {
	ex, err := t.o.get(ctx, t.env, &httpx.Session{Cookie: h.Cookie, Secrets: cookieValues(h.Cookie)})
	return err != nil || t.o.isSignedIn(ex)
}

func (t *totpTester) anySignedIn(ctx context.Context, sessions []*httpx.Session) *httpx.Exchange {
	for _, s := range sessions {
		if ex, err := t.o.get(ctx, t.env, s); err == nil && t.o.isSignedIn(ex) {
			return ex
		}
	}
	return nil
}

// testOldRecovery makes new recovery codes on the settings page, and signs
// in with one of the old ones.
func (t *totpTester) testOldRecovery(ctx context.Context) {
	e := t.acct.TOTPEnrollment
	if e == nil || e.Page == "" || len(t.acct.Recovery) == 0 {
		return
	}
	tab, err := t.pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return
	}
	defer tab.Close()
	// Signed in with a recovery code, when one can be spared: a sign-in
	// with the app's waits for a fresh one.
	sctx := ctx
	if n := len(t.acct.Recovery); n > 1 {
		code := t.acct.Recovery[n-1]
		t.acct.Recovery = t.acct.Recovery[:n-1]
		sctx = context.WithValue(withCode(ctx, func(context.Context) (string, error) { return code, nil }), recoveryKey{}, true)
	}
	if _, problem := signInTab(sctx, t.env, tab, t.acct); problem != "" {
		t.env.Log.Debug("totp: no sign-in to make new recovery codes in", "problem", problem)
		return
	}
	t.refused.Store(0)
	if tab.Navigate(ctx, e.Page) != nil {
		return
	}
	fresh := notInSecret(tab.RenewRecovery(ctx, t.acct.Password(), t.code), t.key)
	if len(fresh) == 0 || slices.ContainsFunc(fresh, func(c string) bool { return slices.Contains(t.acct.Recovery, c) }) {
		return // no way to make new ones, or the same codes shown again
	}
	t.env.HTTP.AddSecrets(fresh...)
	old := t.acct.Recovery[len(t.acct.Recovery)-1]
	t.acct.Recovery = fresh
	rctx := context.WithValue(ctx, recoveryKey{}, true)
	if _, problem := t.signIn(rctx, func(context.Context) (string, error) { return old, nil }); problem != "" {
		return
	}
	t.emit(ruleOldRecovery, "", map[string]string{"page": e.Page,
		"how": "after new recovery codes were made on " + e.Page + ", one of the old ones still signed in"})
}

// testLimitAddress, with the second factor locked after wrong codes, signs
// in with the right code and a made-up client address in the headers a
// proxy adds: signed in then, and still refused without them, the limit is
// kept by an address the client chooses.
func (t *totpTester) testLimitAddress(ctx context.Context, wrong int) {
	ip := madeUpAddress()
	h := map[string]string{}
	for _, n := range lockoutHeaders {
		h[n] = ip
	}
	h["Forwarded"] = "for=" + ip
	if _, problem := t.signIn(signInWithHeaders(ctx, h), t.code); problem != "" {
		return
	}
	if _, problem := t.signIn(ctx, t.code); problem == "" {
		t.env.Note("the limit on " + t.acct.Name + "'s wrong codes had ended by the time client-address headers were tried")
		return
	}
	t.emit(ruleLimitBypass, "address", map[string]string{"wrong_codes": strconv.Itoa(wrong),
		"headers": strings.Join(lockoutHeaders, ", "),
		"how": "locked out after " + strconv.Itoa(wrong) + " wrong codes, the account signed in with the right one when the " +
			"browser sent a made-up client address (TEST-NET-3) in the headers a proxy adds, and not without it just after"})
}

// testLimitRace, where limit wrong codes one at a time locked an account,
// sends more at once in one sign-in of another, and the right one a moment
// behind them (see burstCodes): a site that counts a code after checking
// it checks them all.
func (t *totpTester) testLimitRace(ctx context.Context, limit int) {
	if t.o == nil || limit < 1 {
		return
	}
	t.room(ctx, maxRefused) // the window test may have left some counted
	typed := t.wrong()
	h := t.holdCode(ctx, typed, false)
	if h == nil {
		return
	}
	right, err := t.code(ctx)
	if err != nil {
		return
	}
	t.emitLimitRace(ctx, h, typed, right, limit, "locked an account")
}

// emitLimitRace sends the burst, and reports it when more were judged than
// limit, or the right code signed in behind them.
func (t *totpTester) emitLimitRace(ctx context.Context, h *browser.Held, typed, right string, limit int, stopped string) bool {
	n := limit + 10
	judged, in := t.burstCodes(ctx, h, typed, right, n)
	data := map[string]string{"account": t.acct.Name, "wrong_codes": strconv.Itoa(n), "limit": strconv.Itoa(limit)}
	var ev finding.Evidence
	how := fmt.Sprintf("one at a time, %d wrong codes %s; ", limit, stopped)
	switch {
	case in != nil:
		ev = in.Evidence()
		how += fmt.Sprintf("in one sign-in, %d were sent at once and the right one behind them, and it signed in", n)
	case judged > limit+1:
		data["wrong_codes"] = strconv.Itoa(judged)
		how += fmt.Sprintf("in one sign-in, %d sent at once were judged before the site answered that it had stopped", judged)
	default:
		return false
	}
	data["how"] = how
	ev.Data = data
	// Firm: in what order the site took them isn't seen.
	t.env.Emit(finding.Finding{RuleID: ruleLimitBypass, Confidence: finding.ConfidenceFirm, Location: t.location(), Key: "together", Evidence: ev})
	return true
}

// burstLag is how far behind the wrong codes the right one is sent: enough
// for a site that counts as it checks to have counted them.
const burstLag = 150 * time.Millisecond

// burstCodes sends n wrong codes at once in a held request, and the right
// one burstLag behind them. It returns the page that shows the right one
// signed in, if it did, and how many wrong ones the site judged: those
// answered as one before them was, or 0 where one after them all is
// answered so too (the site doesn't say when it has stopped judging).
func (t *totpTester) burstCodes(ctx context.Context, h *browser.Held, typed, right string, n int) (int, *httpx.Exchange) {
	send := func(ctx context.Context, c string) (string, []*httpx.Session) {
		body := bytes.ReplaceAll(h.Body, []byte(typed), []byte(c))
		ex, sessions, err := sendHeld(ctx, t.env, h, strings.ReplaceAll(h.URL, typed, c), h.Cookie, body)
		if err != nil {
			return "", nil
		}
		return lockShape(ex) + " " + strconv.FormatBool(asksAgain(ex)) + " " + titleOf(ex), sessions
	}
	tctx, together, err := t.env.HTTP.Together(ctx, n+1)
	if err != nil || together < n+1 {
		return 0, nil
	}
	first, _ := send(ctx, t.wrong())
	if first == "" {
		return 0, nil
	}
	shapes := make([]string, n)
	var sessions []*httpx.Session
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		c := t.wrong()
		wg.Go(func() {
			<-start
			shapes[i], _ = send(tctx, c)
		})
	}
	wg.Go(func() {
		<-start
		select {
		case <-time.After(burstLag):
			_, sessions = send(tctx, right)
		case <-ctx.Done():
		}
	})
	close(start)
	wg.Wait()
	if ex := t.anySignedIn(ctx, sessions); ex != nil {
		return 0, ex
	}
	// What the site answers once it has stopped judging.
	stopped, _ := send(ctx, t.wrong())
	if stopped == first {
		return 0, nil
	}
	judged := 1
	for _, s := range shapes {
		if s == first {
			judged++
		}
	}
	return judged, nil
}

func titleOf(ex *httpx.Exchange) string {
	if m := titleTag.FindSubmatch(ex.Body); m != nil {
		return string(bytes.TrimSpace(m[1]))
	}
	return ""
}
