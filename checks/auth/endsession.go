package auth

import (
	"context"
	"strconv"

	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// sessionPages are where sites list the account's sessions: tried first.
var sessionPages = []string{"/my/sessions", "/settings/sessions", "/account/sessions", "/accounts/sessions/", "/settings/user/security",
	"/user/settings/security", "/settings/security", "/account/security", "/settings/devices", "/account/devices"}

// maxEndSessions bounds the sessions ended from the list.
const maxEndSessions = 8

// testEndSession finds the list of the account's sessions on its settings
// pages, and ends the others (each row's own control, never one that ends
// them all) until the account's other session is signed out (ASVS V7.5.2).
// Every other session ended, and that one still signed in, is reported;
// so is ending a session without the password being asked again. It
// reports whether it ended any.
func (l *lifecycle) testEndSession(ctx context.Context) bool {
	env := l.env
	if l.oracle == nil || l.distrustOracle || l.other == nil {
		env.Log.Debug("ending a session not tested: no page tells a session signed in", "oracle", l.oracle != nil, "distrust", l.distrustOracle)
		return false
	}
	alive := func() bool {
		ex, err := l.oracle.get(ctx, env, l.other.session)
		return err == nil && l.oracle.isSignedIn(ex)
	}
	if !alive() {
		env.Log.Debug("ending a session not tested: the other session doesn't look signed in", "oracle", l.oracle.url)
		return false
	}
	tab, problem := l.signedInTab(ctx)
	if tab == nil {
		env.Log.Debug("ending a session not tested", "problem", problem)
		return false
	}
	defer tab.Close()
	page, _ := l.findSettingsPage(ctx, tab, func() bool { return tab.FindSessionRows().Found }, sessionPages...)
	if page == "" {
		env.Note("ending a session from the account's list not tested: no list of its sessions with a control to end one found")
		return false
	}
	ended, asked, stuck := 0, false, false
	rows := tab.FindSessionRows().Rows
	for ended < maxEndSessions && ctx.Err() == nil {
		if ended > 0 {
			if l.openSettings(ctx, tab, page) != nil {
				break
			}
			now := tab.FindSessionRows()
			if !now.Found {
				break // none left to end but this browser's
			}
			if now.Rows >= rows {
				stuck = true // the last one ended is still listed
				break
			}
			rows = now.Rows
		}
		pressed, pw := tab.EndSession(ctx, l.acct.Password())
		if !pressed {
			break
		}
		ended++
		asked = asked || pw
		if !alive() {
			break
		}
	}
	if ended == 0 {
		return false
	}
	env.Log.Debug("ended sessions from the list", "page", page, "ended", ended, "password_asked", asked)
	stillIn := alive()
	// This browser still signed in: the rows ended were others' (one not
	// marked as current may have been its own).
	selfIn := false
	if c, _, err := tab.Cookies(env.Target); err == nil && c != "" {
		ex, err := l.oracle.get(ctx, env, &httpx.Session{Cookie: c, Secrets: cookieValues(c)})
		selfIn = err == nil && l.oracle.isSignedIn(ex)
	}
	if stillIn && !selfIn {
		env.Note("ending a session from the account's list not judged: ending them signed this browser out too")
	}
	if stillIn && selfIn && (ended < maxEndSessions || stuck) {
		ex, _ := l.oracle.get(ctx, env, l.other.session)
		ev := finding.Evidence{}
		if ex != nil {
			ev = ex.Evidence()
		}
		ev.Data = map[string]string{"account": l.acct.Name, "page": page, "ended": strconv.Itoa(ended), "checked_at": l.oracle.url,
			"how": "the account's other sessions were ended from its list (each listed one, or until ending one left it listed), and a session signed in before is still signed in"}
		env.Emit(finding.Finding{RuleID: ruleEndIneffective, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: page}, Evidence: ev})
	}
	if !stillIn && !asked {
		env.Emit(finding.Finding{RuleID: ruleEndNoReauth, Confidence: finding.ConfidenceFirm, Location: finding.Location{URL: page},
			Evidence: finding.Evidence{Data: map[string]string{"account": l.acct.Name, "page": page,
				"how": "another session was ended from the account's list without the password (or a code) being asked again"}}})
	}
	return true
}
