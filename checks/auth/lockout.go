package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Lockout{}) }

const (
	ruleLockoutMissing = "auth.lockout.missing"
	ruleLockoutRace    = "auth.lockout.race"
	ruleLockoutHeader  = "auth.lockout.header-bypass"
)

// lockoutAttempts is how many wrong passwords the check enters: one more
// than the 10 PCI DSS allows before a lockout (8.3.4).
var lockoutAttempts = 11

// lockoutBurst is how many wrong passwords go at once, testing whether
// the attempt counter keeps up (at most the rate limit's burst).
var lockoutBurst = 20

// lockoutHeaders are the headers a site may take the client's address
// from, behind a proxy: a lock kept by address, read from one of them, is
// one a client lifts by sending another.
var lockoutHeaders = []string{"X-Forwarded-For", "X-Real-IP", "Client-IP", "True-Client-IP", "X-Client-IP",
	"X-Cluster-Client-IP", "Forwarded", "CF-Connecting-IP", "Fastly-Client-IP", "X-Originating-IP"}

// Lockout checks that repeated wrong passwords lock an account, with an
// account the scan registered (never one it was given). It runs after
// every other check that signs in, since a working lockout locks the
// account.
//
//   - At once: a sign-in with a wrong password is filled in the browser
//     and held before it leaves; one copy of it is sent alone (what a
//     wrong password's answer looks like), then lockoutBurst copies, each
//     with a wrong password of its own, together; then the right password
//     signs in (or not). Locked, and more than 10 of the burst answered
//     as the one alone was (one more sent now is answered otherwise): the
//     site checked more guesses than a lockout allows before it counted
//     them (auth.lockout.race). Still signing in, lockoutAttempts copies
//     are sent one at a time: if those lock the account, the counter that
//     works one at a time didn't count the burst (auth.lockout.race too).
//   - One at a time, in the browser: lockoutAttempts wrong passwords, each
//     in a session of its own, then the right one: still signing in is
//     auth.lockout.missing.
//   - Whenever the account is locked: one sign-in sending a made-up client
//     address in the headers a proxy adds (X-Forwarded-For and the like).
//     Signing in with them, and not without them just after, is a lock
//     kept by an address the client chooses (auth.lockout.header-bypass).
type Lockout struct{}

func (Lockout) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.lockout",
		Name: "Account lockout",
		Description: "With an account the scan registered, sends wrong passwords at once, then one at a time, then the " +
			"right one, and reports it still signing in: no lockout after 10 attempts, or none for attempts sent " +
			"together. When the account locks, signs in with a made-up client address in X-Forwarded-For and the like, " +
			"and reports that lifting the lock. Needs register.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Intrusive,
		After: []string{"auth.sessions", "auth.totp", "auth.password-reset", "auth.password-returned", "auth.oauth-flow",
			"auth.ldap-login", "auth.password-exact", "auth.account-lifecycle", "auth.email-code"},
		Tags:  []string{"auth", "brute-force"},
		Rules: []string{ruleLockoutMissing, ruleLockoutRace, ruleLockoutHeader},
	}
}

// lockoutAccount is the account to test: the last one the scan registered
// that signs in with a form.
func lockoutAccount(cfg *auth.Config) *auth.Account {
	if cfg == nil {
		return nil
	}
	var pick *auth.Account
	for _, a := range cfg.Accounts {
		if a.Registered && a.Form != nil && a.Form.Password.Value() != "" {
			pick = a
		}
	}
	return pick
}

func (Lockout) Run(ctx context.Context, env *engine.Env) error {
	acct := lockoutAccount(env.Settings.Auth)
	if acct == nil {
		if cfg := env.Settings.Auth; cfg != nil && len(cfg.Accounts) > 0 {
			env.Note("account lockout not tested: it needs an account the scan registered (register:), never one it was given")
		}
		return nil
	}
	first, problem := signInAccount(ctx, env, acct, signInApart)
	if problem != "" {
		env.Note("account lockout not tested: " + acct.Name + " doesn't sign in (" + problem + ")")
		return nil
	}
	l := &locker{env: env, acct: acct, page: first.page}
	if held, wrong := l.hold(ctx); held != nil {
		// One alone first: what a wrong password's answer looks like.
		ref, err := l.replay(ctx, held, wrong, randomPassword())
		if err != nil {
			return nil
		}
		wrongShape := lockShape(ref)
		answers := l.burst(ctx, held, wrong)
		sent := len(answers)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !l.signsIn(ctx) {
			// Locked: how many of the burst were checked first? A
			// counter that keeps up checks no more than its limit.
			checked := 0
			if after, err := l.replay(ctx, held, wrong, randomPassword()); err == nil && lockShape(after) != wrongShape {
				for _, ex := range answers {
					if lockShape(ex) == wrongShape {
						checked++
					}
				}
			}
			if checked+1 > lockoutAttempts-1 {
				ev := finding.Evidence{Data: map[string]string{"account": acct.Name, "at_once": strconv.Itoa(sent),
					"checked": strconv.Itoa(checked), "request": held.Method + " " + held.URL,
					"how": fmt.Sprintf("of %d wrong passwords sent at once (after one alone), %d were answered as a wrong "+
						"password, as the one alone was, before the account locked: more than the 10 attempts a lockout "+
						"should allow", sent, checked)}}
				env.Emit(finding.Finding{RuleID: ruleLockoutRace, Confidence: finding.ConfidenceFirm,
					Location: finding.Location{URL: held.URL, Method: held.Method}, Evidence: ev})
			} else {
				env.Note(strconv.Itoa(sent) + " wrong passwords sent at once locked " + acct.Name +
					" (or slowed its sign-ins): the lockout keeps up with attempts sent together")
			}
			l.testHeaders(ctx)
			return nil
		}
		seq := l.oneByOne(ctx, held, wrong)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if seq > 0 && !l.signsIn(ctx) {
			ev := finding.Evidence{Data: map[string]string{"account": acct.Name, "at_once": strconv.Itoa(sent),
				"one_at_a_time": strconv.Itoa(seq), "request": held.Method + " " + held.URL,
				"how": fmt.Sprintf("%d wrong passwords sent at once left the account signing in with its own; %d more, "+
					"sent one at a time, locked it", sent, seq)}}
			env.Emit(finding.Finding{RuleID: ruleLockoutRace, Confidence: finding.ConfidenceFirm,
				Location: finding.Location{URL: held.URL, Method: held.Method}, Evidence: ev})
			l.testHeaders(ctx)
			return nil
		}
		l.replayed = sent + seq
	}
	refused := 0
	for range lockoutAttempts {
		if err := ctx.Err(); err != nil {
			return err
		}
		wrong := *acct
		form := *acct.Form
		form.Password = auth.NewSecret(randomPassword())
		form.TOTP = nil
		wrong.Form = &form
		if _, problem := signInAccount(signInOnce(ctx), env, &wrong, signInApart); problem == "" {
			env.Note("account lockout not tested: a wrong password signed " + acct.Name + " in")
			return nil
		}
		refused++
	}
	if _, problem := signInAccount(ctx, env, acct, signInApart); problem != "" {
		env.Note("after " + strconv.Itoa(refused) + " wrong passwords, " + acct.Name + " no longer signs in with its own (" +
			problem + "): the site locks accounts (or slows sign-ins); how long for wasn't tested")
		l.testHeaders(ctx)
		return nil
	}
	data := map[string]string{"account": acct.Name, "wrong_passwords": strconv.Itoa(refused),
		"how": strconv.Itoa(refused) + " wrong passwords in a row, each in a session of its own, then the right one signed in"}
	if l.replayed > 0 {
		data["also_sent"] = strconv.Itoa(l.replayed) + " wrong passwords sent by replaying the sign-in request, before"
	}
	env.Emit(finding.Finding{RuleID: ruleLockoutMissing, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: l.loginURL(), Method: "POST"}, Evidence: finding.Evidence{Data: data}})
	return nil
}

// locker tests one account's lockout.
type locker struct {
	env      *engine.Env
	acct     *auth.Account
	replayed int      // wrong passwords sent by replaying the held sign-in
	page     *url.URL // the sign-in page, as signing in found it
}

// signsIn reports whether the account signs in with its own password.
func (l *locker) signsIn(ctx context.Context) bool {
	_, problem := signInAccount(ctx, l.env, l.acct, signInApart)
	return problem == ""
}

// hold fills the sign-in form with a wrong password, in a browser context
// of its own, and holds the request it sends: nil when the browser isn't
// there, or the request doesn't carry the password as typed (a sign-in in
// steps, a password the page's script transforms), which can't be sent
// again with another.
func (l *locker) hold(ctx context.Context) (*browser.Held, string) {
	pool, done := l.env.Browser()
	defer done()
	if !pool.Available() || l.page == nil {
		return nil, ""
	}
	tab, err := pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return nil, ""
	}
	defer tab.Close()
	site := l.env.Target.Hostname()
	tab.SetScope(func(host string) bool { return strings.EqualFold(host, site) })
	if err := tab.Navigate(ctx, l.page.String()); err != nil {
		return nil, ""
	}
	wrong := randomPassword()
	held, err := tab.HoldSubmit(ctx, func() error {
		_, _ = tab.SubmitLogin(ctx, l.acct.Form.User, wrong)
		return nil
	}, func(o browser.Outbound) bool { return browser.SubmitRequest(o, site, "") }, 15*time.Second)
	if err != nil {
		l.env.Log.Debug("holding a sign-in failed", "err", err)
		return nil, ""
	}
	if swapPassword(held.Body, wrong, "x") == nil {
		l.env.Note("wrong passwords sent at once not tested: the sign-in request doesn't carry the password as typed")
		return nil, ""
	}
	return held, wrong
}

// swapPassword returns body with the password old replaced by new (as is,
// or form-encoded), or nil if body doesn't hold it.
func swapPassword(body []byte, old, new string) []byte {
	for _, enc := range []func(string) string{func(s string) string { return s }, url.QueryEscape} {
		if o := []byte(enc(old)); bytes.Contains(body, o) {
			return bytes.ReplaceAll(body, o, []byte(enc(new)))
		}
	}
	return nil
}

// replay sends the held sign-in with password pw in place of the one typed.
func (l *locker) replay(ctx context.Context, held *browser.Held, typed, pw string) (*httpx.Exchange, error) {
	req, err := http.NewRequestWithContext(httpx.Anonymous(ctx), held.Method, held.URL, bytes.NewReader(swapPassword(held.Body, typed, pw)))
	if err != nil {
		return nil, err
	}
	req.Header = held.Header.Clone()
	if held.Cookie != "" {
		req.Header.Set("Cookie", held.Cookie)
	}
	return l.env.HTTP.Do(req)
}

// burst sends lockoutBurst copies of the held sign-in at once, each with a
// wrong password of its own, and returns their answers.
func (l *locker) burst(ctx context.Context, held *browser.Held, typed string) []*httpx.Exchange {
	tctx, n, err := l.env.HTTP.Together(ctx, lockoutBurst)
	if err != nil || n == 0 {
		return nil
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var answers []*httpx.Exchange
	start := make(chan struct{})
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if ex, err := l.replay(tctx, held, typed, randomPassword()); err == nil {
				mu.Lock()
				answers = append(answers, ex)
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()
	return answers
}

// lockWords are what a sign-in page says when it won't check a password.
var lockWords = regexp.MustCompile(`(?i)too many|locked|try again (later|in)|temporarily|blocked|suspended|wait \d+|` +
	`please wait|rate limit`)

// lockShape sums up a sign-in's answer: its status, where it redirects,
// and whether its page says the account or client is held back.
func lockShape(ex *httpx.Exchange) string {
	loc := ""
	if l := ex.Response.Header.Get("Location"); l != "" {
		if u, err := ex.Request.URL.Parse(l); err == nil {
			loc = u.Path
		}
	}
	return fmt.Sprintf("%d %s locked=%t", ex.Response.StatusCode, loc, lockWords.MatchString(visibleText(string(ex.Body))))
}

// oneByOne sends lockoutAttempts copies of the held sign-in one after the
// other, each with a wrong password of its own, and returns how many were
// answered.
func (l *locker) oneByOne(ctx context.Context, held *browser.Held, typed string) int {
	answered := 0
	for range lockoutAttempts {
		if ctx.Err() != nil {
			break
		}
		if _, err := l.replay(ctx, held, typed, randomPassword()); err == nil {
			answered++
		}
	}
	return answered
}

// madeUpAddress is an address from TEST-NET-3 (RFC 5737), which no client
// has.
func madeUpAddress() string {
	b := make([]byte, 1)
	_, _ = rand.Read(b)
	return "203.0.113." + strconv.Itoa(1+int(b[0])%254)
}

// testHeaders, with the account locked, signs in with a made-up client
// address in every header a proxy may add; if that works, names the
// header that did (one at a time, each with an address of its own), and
// checks the account is still locked without them.
func (l *locker) testHeaders(ctx context.Context) {
	with := func(names []string) bool {
		ip := madeUpAddress()
		h := map[string]string{}
		for _, n := range names {
			if n == "Forwarded" {
				h[n] = "for=" + ip
			} else {
				h[n] = ip
			}
		}
		_, problem := signInAccount(signInWithHeaders(signInOnce(ctx), h), l.env, l.acct, signInApart)
		return problem == ""
	}
	if !with(lockoutHeaders) {
		return
	}
	var named []string
	for _, h := range lockoutHeaders {
		if ctx.Err() != nil {
			return
		}
		if with([]string{h}) {
			named = append(named, h)
			break
		}
	}
	if _, problem := signInAccount(signInOnce(ctx), l.env, l.acct, signInApart); problem == "" {
		l.env.Note("the lock on " + l.acct.Name + " had ended by the time client-address headers were tried")
		return
	}
	which := strings.Join(named, ", ")
	if which == "" {
		which = "several together (" + strings.Join(lockoutHeaders, ", ") + ")"
	}
	sort.Strings(named)
	l.env.Emit(finding.Finding{RuleID: ruleLockoutHeader, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: l.loginURL(), Method: "POST"},
		Evidence: finding.Evidence{Data: map[string]string{"account": l.acct.Name, "headers": which,
			"how": "locked out after wrong passwords, the account signed in with its own password when the sign-in " +
				"sent a made-up client address (TEST-NET-3) in " + which + ", and not without it just after"}}})
}

// loginURL is the sign-in page, for a finding's location.
func (l *locker) loginURL() string {
	if l.page != nil {
		return l.page.String()
	}
	return l.acct.LoginURL()
}
