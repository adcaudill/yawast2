package auth

import (
	"bytes"
	"context"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/httpx"
)

const (
	rule2FACodeRace     = "auth.totp.code-race"
	rule2FARecoveryRace = "auth.totp.recovery-race"
)

// codeRaceSessions is how many sessions enter one code at once.
var codeRaceSessions = 4

// holdCode signs in with the password in a browser context of its own and,
// at the code prompt, enters code and holds its submission before it
// leaves: the request, with that session's cookies, or nil. With recovery,
// code is entered where the prompt takes recovery codes.
func (t *totpTester) holdCode(ctx context.Context, code string, recovery bool) *browser.Held {
	tab, err := t.pool.NewIsolatedTab(ctx, nil)
	if err != nil {
		return nil
	}
	defer tab.Close()
	site := t.env.Target.Hostname()
	var mu sync.Mutex
	var held *browser.Outbound
	var tap *browser.Tap
	cctx := withCode(ctx, func(context.Context) (string, error) {
		tap, _ = tab.StartTap(func(o browser.Outbound) bool {
			if !browser.SubmitRequest(o, site, code) || !bytes.Contains(o.Body, []byte(code)) {
				return false
			}
			mu.Lock()
			defer mu.Unlock()
			if held != nil {
				return false
			}
			c := o
			held = &c
			return true
		})
		return code, nil
	})
	if recovery {
		cctx = context.WithValue(cctx, recoveryKey{}, true)
	}
	_, _ = signInWith(cctx, t.env, tab, t.acct, t.acct.User(), t.acct.Password(), false)
	if tap != nil {
		tap.Stop()
	}
	mu.Lock()
	defer mu.Unlock()
	if held == nil {
		return nil
	}
	return tab.HeldFrom(*held)
}

// raceCode holds codeRaceSessions sessions at the code prompt, each with
// code entered, sends their submissions at once, and returns how many
// sessions are signed in after (by t.o), of how many were sent: none, when
// a session was signed in before its code went.
func (t *totpTester) raceCode(ctx context.Context, code string, recovery bool) (signedIn, sent int) {
	var helds []*browser.Held
	for range codeRaceSessions {
		if ctx.Err() != nil {
			return 0, 0
		}
		if h := t.holdCode(ctx, code, recovery); h != nil {
			helds = append(helds, h)
		}
	}
	if len(helds) < 2 {
		return 0, 0
	}
	// Each session must be signed out before the code goes: a site whose
	// password alone reaches signed-in pages (auth.totp.bypass) would
	// count every one.
	for _, h := range helds {
		if ex, err := t.o.get(ctx, t.env, &httpx.Session{Cookie: h.Cookie, Secrets: cookieValues(h.Cookie)}); err != nil || t.o.isSignedIn(ex) {
			return 0, 0
		}
	}
	tctx, n, err := t.env.HTTP.Together(ctx, len(helds))
	if err != nil || n < 2 {
		return 0, 0
	}
	helds = helds[:n]
	sessions := make([]*httpx.Session, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i, h := range helds {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			req, err := http.NewRequestWithContext(httpx.Anonymous(tctx), h.Method, h.URL, bytes.NewReader(h.Body))
			if err != nil {
				return
			}
			req.Header = h.Header.Clone()
			if h.Cookie != "" {
				req.Header.Set("Cookie", h.Cookie)
			}
			ex, err := t.env.HTTP.Do(req)
			if err != nil {
				return
			}
			c := mergeCookies(h.Cookie, ex.Response.Header.Values("Set-Cookie"))
			sessions[i] = &httpx.Session{Cookie: c, Secrets: cookieValues(c)}
		}()
	}
	close(start)
	wg.Wait()
	for _, s := range sessions {
		if s == nil {
			continue
		}
		if ex, err := t.o.get(ctx, t.env, s); err == nil && t.o.isSignedIn(ex) {
			signedIn++
		}
	}
	return signedIn, n
}

// testCodeRace enters one fresh code in several sessions at once, where a
// code used once is refused after (testReuse found no reuse): more than
// one session signed in is the code used more than once
// (auth.totp.code-race).
func (t *totpTester) testCodeRace(ctx context.Context) {
	if t.o == nil || t.reused {
		return
	}
	step, err := t.waitFreshStep(ctx, 25*time.Second)
	if err != nil {
		return
	}
	code := t.key.Code(step)
	t.markUsed(step)
	in, sent := t.raceCode(ctx, code, false)
	if in < 2 {
		return
	}
	t.emit(rule2FACodeRace, "", map[string]string{"sessions": strconv.Itoa(sent), "signed_in": strconv.Itoa(in),
		"how": strconv.Itoa(sent) + " sessions, each signed in with the password and held at the code prompt, sent one " +
			"code at once: " + strconv.Itoa(in) + " were signed in after, where the same code entered again after " +
			"one sign-in is refused"})
}

// testRecoveryRace enters one recovery code in several sessions at once,
// where a recovery code used once is refused after: more than one session
// signed in is the code used more than once (auth.totp.recovery-race). It
// spends a recovery code.
func (t *totpTester) testRecoveryRace(ctx context.Context) {
	if t.o == nil || t.recoveryReused || len(t.acct.Recovery) == 0 {
		return
	}
	code := t.acct.Recovery[len(t.acct.Recovery)-1]
	t.acct.Recovery = t.acct.Recovery[:len(t.acct.Recovery)-1]
	in, sent := t.raceCode(ctx, code, true)
	if in < 2 {
		return
	}
	t.emit(rule2FARecoveryRace, "", map[string]string{"sessions": strconv.Itoa(sent), "signed_in": strconv.Itoa(in),
		"how": strconv.Itoa(sent) + " sessions, each signed in with the password and held at the code prompt, sent one " +
			"recovery code at once: " + strconv.Itoa(in) + " were signed in after, where a recovery code used once " +
			"is refused after"})
}
