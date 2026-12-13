package auth

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/totp"
)

func TestOAuthRenewAt(t *testing.T) {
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
	for raw, want := range map[string]time.Duration{`3600`: time.Hour, `"300"`: 5 * time.Minute, `1.5`: 1500 * time.Millisecond,
		``: 0, `null`: 0, `-5`: 0, `"soon"`: 0} {
		if got := expiresIn(json.RawMessage(raw)); got != want {
			t.Errorf("%s: %s", raw, got)
		}
	}
}

func TestPlaintextTokenURL(t *testing.T) {
	for u, want := range map[string]bool{"https://auth.example.com/t": false, "http://localhost:8080/t": false,
		"http://127.0.0.1/t": false, "http://[::1]/t": false, "http://keycloak:8080/t": true, "http://10.0.0.5/t": true} {
		if got := plaintextTokenURL(&authcfg.OAuth2{TokenURL: u}); got != want {
			t.Errorf("%s: %v", u, got)
		}
	}
}

func TestCommandRenewAt(t *testing.T) {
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
	if a == b && k.Code(k.Step(time.Now())) == a {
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
