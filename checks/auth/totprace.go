package auth

import (
	"bytes"
	"context"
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
		if t.heldSignedIn(ctx, h) {
			return 0, 0
		}
	}
	tctx, n, err := t.env.HTTP.Together(ctx, len(helds))
	if err != nil || n < 2 {
		return 0, 0
	}
	helds = helds[:n]
	sessions := make([][]*httpx.Session, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i, h := range helds {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, got, err := sendHeld(tctx, t.env, h, h.URL, h.Cookie, h.Body)
			if err == nil {
				sessions[i] = got
			}
		}()
	}
	close(start)
	wg.Wait()
	for _, s := range sessions {
		if t.anySignedIn(ctx, s) != nil {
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
	in, sent := t.raceCode(ctx, code, false)
	t.refused.Add(int64(sent - in))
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
// signed in is the code used more than once (auth.totp.recovery-race). A
// server with few processes free may still take them in turn, so it tries
// up to recoveryRaceTries times, and spends a recovery code each.
func (t *totpTester) testRecoveryRace(ctx context.Context) {
	if t.o == nil || t.recoveryReused {
		return
	}
	for try := range recoveryRaceTries {
		if len(t.acct.Recovery) == 0 || (try > 0 && len(t.acct.Recovery) < 3) || ctx.Err() != nil {
			return
		}
		t.room(ctx, 3)
		code := t.acct.Recovery[len(t.acct.Recovery)-1]
		t.acct.Recovery = t.acct.Recovery[:len(t.acct.Recovery)-1]
		in, sent := t.raceCode(ctx, code, true)
		t.refused.Add(int64(sent - in))
		if in < 2 {
			continue
		}
		t.emit(rule2FARecoveryRace, "", map[string]string{"sessions": strconv.Itoa(sent), "signed_in": strconv.Itoa(in),
			"how": strconv.Itoa(sent) + " sessions, each signed in with the password and held at the code prompt, sent one " +
				"recovery code at once: " + strconv.Itoa(in) + " were signed in after, where a recovery code used once " +
				"is refused after"})
		return
	}
}

// recoveryRaceTries is how many recovery codes the race tries.
const recoveryRaceTries = 4
