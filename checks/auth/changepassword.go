package auth

import (
	"context"
	"slices"
	"strings"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// commonChanged are among the most used passwords in public lists of
// breached ones (as auth.password-policy's), the longer and "complex"
// ones: the two longest that have each kind of character the account's
// password has are tried.
var commonChanged = []string{
	"password1", "1234567890", "Password1", "Password123", "Qwerty123", "Welcome1",
	"Password1!", "P@ssw0rd", "Passw0rd!", "Password123!", "Welcome1!", "Qwerty123!", "Admin@123", "P@ssw0rd123",
	"passwordpassword", "1234567890123456", "Password1234567!", "P@ssw0rd12345678",
}

// maxCommonChanges is how many common passwords a change is tried with.
const maxCommonChanges = 2

// commonFor picks the common passwords to try for an account whose
// password is pw: those with each kind of character pw has, longest first.
func commonFor(pw string) []string {
	kinds := func(s string) (k [4]bool) {
		for _, r := range s {
			switch {
			case r >= 'a' && r <= 'z':
				k[0] = true
			case r >= 'A' && r <= 'Z':
				k[1] = true
			case r >= '0' && r <= '9':
				k[2] = true
			default:
				k[3] = true
			}
		}
		return k
	}
	need := kinds(pw)
	var out []string
	for _, c := range commonChanged {
		have := kinds(c)
		fits := true
		for i := range need {
			fits = fits && (!need[i] || have[i])
		}
		if fits && c != pw {
			out = append(out, c)
		}
	}
	slices.SortStableFunc(out, func(a, b string) int { return len(b) - len(a) })
	return out[:min(len(out), maxCommonChanges)]
}

// testPasswordChange changes the account's password on its settings page
// (a form asking for the current password, when it does): first to a
// common password that fits its rules, which taken (it then signs in) is
// reported (OWASP ASVS V6.2.4, V6.2.12), then to a strong one. After the
// first change that takes, the account's other session still signed in,
// where the form offered no way to end it, is reported (V7.4.3). The
// account keeps the password it last signed in with. It reports whether
// the password changed.
func (l *lifecycle) testPasswordChange(ctx context.Context) bool {
	env := l.env
	if l.acct.Form == nil {
		return false
	}
	tab, problem := l.signedInTab(ctx)
	if tab == nil {
		env.Log.Debug("password change not tested", "problem", problem)
		return false
	}
	defer tab.Close()
	page, _ := l.findSettingsPage(ctx, tab, func() bool { return tab.FindPasswordChange().Found })
	if page == "" {
		env.Note("changing the password not tested: no form that changes it found on the account's settings pages")
		return false
	}
	form := tab.FindPasswordChange()
	// The other session, signed in before the change.
	otherBefore := false
	if l.oracle != nil && !l.distrustOracle && l.other != nil {
		if ex, err := l.oracle.get(ctx, env, l.other.session); err == nil && l.oracle.isSignedIn(ex) {
			otherBefore = true
		}
	}
	env.Log.Debug("password change: the other session before", "signed_in", otherBefore, "oracle", l.oracle != nil, "distrust", l.distrustOracle)
	changed := false
	said := ""
	try := func(next string) bool {
		if l.openSettings(ctx, tab, page) != nil || !tab.FindPasswordChange().Found {
			return false
		}
		if !slices.Contains(commonChanged, next) {
			env.HTTP.AddSecrets(next) // a common one is public
		}
		if !tab.ChangePassword(ctx, l.acct.Password(), next) {
			return false
		}
		text := tab.Text(1500)
		trial := *l.acct
		f := *l.acct.Form
		f.Password = auth.NewSecret(next)
		trial.Form = &f
		if _, problem := signInAccount(signInOnce(ctx), env, &trial, signInApart); problem != "" {
			env.Log.Debug("password change didn't take", "page", page, "problem", problem, "text", truncate(oneLine(text), 300))
			return false
		}
		l.acct.Form.Password = auth.NewSecret(next)
		said += " " + text
		return true
	}
	sessionsChecked := false
	checkSessions := func() {
		if sessionsChecked || !otherBefore {
			return
		}
		sessionsChecked = true
		ex, err := l.oracle.get(ctx, env, l.other.session)
		if err != nil || !l.oracle.isSignedIn(ex) || form.EndsOthers || otherSessionsOffer(said) {
			return
		}
		ev := ex.Evidence()
		ev.Data = map[string]string{"account": l.acct.Name, "checked_at": l.oracle.url, "page": page,
			"how": "after the password was changed, a session signed in before it is still signed in, and the change offered no way to end it"}
		env.Emit(finding.Finding{RuleID: ruleChangeSessionsKept, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: page, Method: "POST"}, Evidence: ev})
	}
	for _, common := range commonFor(l.acct.Password()) {
		if ctx.Err() != nil {
			break
		}
		if try(common) {
			changed = true
			env.Emit(finding.Finding{RuleID: ruleChangeCommon, Confidence: finding.ConfidenceCertain,
				Location: finding.Location{URL: page, Method: "POST"}, Key: "change",
				Evidence: finding.Evidence{Data: map[string]string{"account": l.acct.Name, "password": common,
					"how": "the account's password was changed to " + common + ", one of the most common breached passwords, and it signed in with it"}}})
			checkSessions()
			break
		}
	}
	strong := resetPassword(l.acct)
	if try(strong) {
		changed = true
		checkSessions()
	} else if changed {
		env.Note("the account the scan registered for its lifecycle (" + l.acct.EmailOf() + ") keeps a common password: changing it back failed")
	}
	if !changed {
		env.Note("changing the password not tested: the form at " + page + " didn't change it (the account still signs in with its password)")
	}
	return changed
}

// otherSessionsOffer reports a page's text that offers (or promises) to
// end the account's other sessions.
func otherSessionsOffer(text string) bool {
	t := strings.ToLower(text)
	for _, w := range []string{"other sessions", "other devices", "other browsers", "signed out everywhere", "logged out everywhere",
		"sign out everywhere", "log out everywhere", "all sessions", "all devices"} {
		if strings.Contains(t, w) {
			return true
		}
	}
	return false
}
