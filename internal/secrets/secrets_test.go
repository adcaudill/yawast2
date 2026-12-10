package secrets

import (
	"strings"
	"testing"
)

// Test values are assembled from parts, so no complete credential-shaped
// string sits in the repository (secret scanners would flag it).
func j(parts ...string) string { return strings.Join(parts, "") }

func TestFind(t *testing.T) {
	cases := []struct {
		body, typ string
		kind      Kind
	}{
		{j("const key = '", "-----BEGIN RSA PRIVATE ", "KEY-----\nMIIEowIBAAKCAQEAq7BFUpkGp3+LQmlQ\n-----END RSA PRIVATE KEY-----';"), "private key", Secret},
		{j(`aws_secret_access_key = "`, "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzq3aBc", `Q9Lp"`), "AWS secret access key", Secret},
		{j("token: '", "ghp_", "R3a1T0k3nV4lu3Abcdefghijklmnopqrstuv", "'"), "GitHub token", Secret},
		{j("hook=", "https://hooks.slack.com/services/", "T0ABCDEFG/B0HIJKLMN/", "aBcDeFgHiJkLmNoPqRsTuVwX"), "Slack webhook", Secret},
		{j("stripe('", "sk_", "live_", "51HqLmNpQrStUvWxYz0123456789aBcD", "')"), "Stripe secret key", Secret},
		{j("DATABASE_URL=", "postgres://app:", "Tr0ub4dor-9x", "@db.internal:5432/app"), "connection string with a password", Secret},
		{j("maps.js?key=", "AIza", "SyD3fGhIjKlMnOpQrStUvWxYz0123456789"), "Google API key", Key},
		{j("id: '", "AKIA", "QWERTYUIOP234567", "'"), "AWS access key ID", Key},
	}
	for _, c := range cases {
		got := Find([]byte(c.body))
		if len(got) != 1 || got[0].Type != c.typ || got[0].Kind != c.kind {
			t.Errorf("%s: %+v", c.typ, got)
		}
	}
}

func TestPlaceholders(t *testing.T) {
	for _, body := range []string{
		j("AKIA", "IOSFODNN7EXAMPLE"),
		j(`aws_secret_access_key = "`, "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", `"`),
		j("postgres://user:", "password", "@localhost/db"),
		j("ghp_", "000000000000000000000000000000000000"),
		j("sk_", "live_", "your_key_here_xxxxxxxxxxxxxxxxxx"),
		"-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----",
	} {
		if got := Find([]byte(body)); len(got) != 0 {
			t.Errorf("%q: %+v", body, got)
		}
	}
}

func TestMask(t *testing.T) {
	m := Match{Type: "GitHub token", Value: j("ghp_", "R3a1T0k3nV4lu3Abcdefghijklmnopqrstuv")}
	if got := Mask(m); got != "ghp_********stuv" {
		t.Errorf("Mask = %q", got)
	}
	pk := Match{Type: "private key", Value: j("-----BEGIN EC PRIVATE ", "KEY-----\nabc\n-----END")}
	if got := Mask(pk); got != "BEGIN EC PRIVATE KEY" {
		t.Errorf("Mask = %q", got)
	}
}

func TestCredentialPair(t *testing.T) {
	for body, want := range map[string]bool{
		"redirectUri=``;testingUsername=`testing@juice-sh.op`;testingPassword=`IamUsedForTesting`;ngOnInit(){": true,
		`const cfg = {user: "svc_report", password: "R3port!ng-2026"}`:                                         true,
		`{username: "", password: ""}`:                            false,
		`labels = {email: "Email address", password: "Password"}`: false,
		`login = "admin"; password = "changeme"`:                  false,
		`var password = "Tr0ub4dor&3"`:                            false, // a password alone
	} {
		got := false
		for _, m := range Find([]byte(body)) {
			got = got || m.Type == "username and password in code"
		}
		if got != want {
			t.Errorf("%v, want %v: %s", got, want, body)
		}
	}
}
