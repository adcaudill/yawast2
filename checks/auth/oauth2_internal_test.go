package auth

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/totp"
)

func TestOAuthRenewAt(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		expires, want time.Duration // want: after issue; -1 for none
	}{
		{time.Hour, 59 * time.Minute},         // a minute ahead
		{100 * time.Second, 80 * time.Second}, // a fifth ahead
		{500 * time.Millisecond, time.Second}, // never sooner than a second
		{0, -1},                               // no lifetime given
	} {
		got := oauthToken{expires: tt.expires, issued: at}.renewAt()
		if (tt.want < 0 && !got.IsZero()) || (tt.want >= 0 && !got.Equal(at.Add(tt.want))) {
			t.Errorf("expires %s: renew at %s", tt.expires, got.Sub(at))
		}
	}
}

func TestExpiresIn(t *testing.T) {
	t.Parallel()
	for raw, want := range map[string]time.Duration{`3600`: time.Hour, `"300"`: 5 * time.Minute, `1.5`: 1500 * time.Millisecond,
		``: 0, `null`: 0, `-5`: 0, `"soon"`: 0} {
		if got := expiresIn(json.RawMessage(raw)); got != want {
			t.Errorf("%s: %s", raw, got)
		}
	}
}

func TestPlaintextTokenURL(t *testing.T) {
	t.Parallel()
	for u, want := range map[string]bool{"https://auth.example.com/t": false, "http://localhost:8080/t": false,
		"http://127.0.0.1/t": false, "http://[::1]/t": false, "http://keycloak:8080/t": true, "http://10.0.0.5/t": true} {
		if got := plaintextTokenURL(&authcfg.OAuth2{TokenURL: u}); got != want {
			t.Errorf("%s: %v", u, got)
		}
	}
}

func TestCommandRenewAt(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		every, expires, want time.Duration // want -1: none
	}{
		{0, 0, -1},
		{10 * time.Minute, 0, 10 * time.Minute},
		{0, time.Hour, 59 * time.Minute},
		{10 * time.Minute, time.Hour, 10 * time.Minute}, // the sooner
		{2 * time.Hour, time.Hour, 59 * time.Minute},
	} {
		got := commandRenewAt(&authcfg.Command{Every: tt.every}, oauthToken{expires: tt.expires, issued: at})
		if (tt.want < 0 && !got.IsZero()) || (tt.want >= 0 && !got.Equal(at.Add(tt.want))) {
			t.Errorf("every %s expires %s: %s", tt.every, tt.expires, got.Sub(at))
		}
	}
}

// A code is never entered twice: the second sign-in in a time step waits
// for the next step's code.
func TestCurrentCodeNoReuse(t *testing.T) {
	t.Parallel()
	k := totp.Key{Secret: []byte("no-reuse-test-secret"), Digits: 6, Period: 5 * time.Second, Algo: "SHA1"}
	ctx := context.Background()
	a, err := currentCode(ctx, k)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	b, err := currentCode(ctx, k)
	if err != nil {
		t.Fatal(err)
	}
	if a == b && k.Code(k.Step(totp.Now())) == a {
		t.Fatalf("the same code twice: %s", a)
	}
	if time.Since(start) > 2*k.Period {
		t.Errorf("waited %s", time.Since(start))
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := currentCode(cancelled, k); err == nil {
		t.Error("a cancelled wait returned a code")
	}
}

func TestPasswordCandidates(t *testing.T) {
	t.Parallel()
	alnum := regexp.MustCompile(`^[A-Za-z0-9]+$`)
	for _, tt := range []struct {
		name  string
		rules browser.PasswordRules
		check func(pw string) bool
	}{
		{"no rules", browser.PasswordRules{}, func(pw string) bool { return len(pw) >= 8 && len(pw) <= 20 }},
		{"maxlength", browser.PasswordRules{MaxLength: 12}, func(pw string) bool { return len(pw) <= 12 }},
		{"pattern", browser.PasswordRules{Pattern: "[A-Za-z0-9]+"}, alnum.MatchString},
		{"hint: range and alphanumeric", browser.PasswordRules{Hint: "8-12 characters, letters and numbers only."},
			func(pw string) bool { return len(pw) >= 8 && len(pw) <= 12 && alnum.MatchString(pw) }},
		{"hint: at most", browser.PasswordRules{Hint: "Use at most 10 characters"}, func(pw string) bool { return len(pw) <= 10 }},
		{"hint: at least 24", browser.PasswordRules{Hint: "at least 24 characters"}, func(pw string) bool { return len(pw) >= 24 }},
	} {
		got := passwordCandidates(tt.rules)
		if len(got) == 0 {
			t.Errorf("%s: none", tt.name)
			continue
		}
		for _, pw := range got {
			if !tt.check(pw) {
				t.Errorf("%s: %q doesn't fit", tt.name, pw)
			}
			if !regexp.MustCompile(`[A-Z]`).MatchString(pw) || !regexp.MustCompile(`[a-z]`).MatchString(pw) || !regexp.MustCompile(`[0-9]`).MatchString(pw) {
				t.Errorf("%s: %q lacks a capital, a small letter, or a digit", tt.name, pw)
			}
		}
		if tt.name == "no rules" && (len(got[0]) != 20 || strings.Count(got[0], "!")+strings.Count(got[0], "@") < 2 || !alnum.MatchString(got[len(got)-1])) {
			t.Errorf("no rules: the strongest (20, a symbol) first, an alphanumeric one last: %q", got)
		}
	}
}
