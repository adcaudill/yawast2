package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// fakeOp answers op as the 1Password CLI would, for one item and one
// secret reference, counting its calls.
func fakeOp(t *testing.T) *int {
	t.Helper()
	calls := 0
	old := runOp
	t.Cleanup(func() { runOp = old })
	runOp = func(_ context.Context, args ...string) ([]byte, error) {
		calls++
		joined := strings.Join(args, " ")
		switch {
		case strings.HasPrefix(joined, "item get Gitea admin --format json --vault Work"),
			strings.HasPrefix(joined, "item get abc123 --format json"):
			return []byte(`{"id":"abc123","title":"Gitea admin","urls":[{"primary":true,"href":"https://git.example.com/user/login"}],
				"fields":[{"id":"username","type":"STRING","purpose":"USERNAME","label":"username","value":"admin"},
				{"id":"password","type":"CONCEALED","purpose":"PASSWORD","label":"password","value":"op-pass-1"},
				{"id":"notesPlain","type":"STRING","purpose":"NOTES","label":"notesPlain","value":"hi"},
				{"id":"TOTP_x","type":"OTP","label":"one-time password","value":"otpauth://totp/Gitea:admin?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP","totp":"123456"}]}`), nil
		case strings.HasPrefix(joined, "item get nopass"):
			return []byte(`{"fields":[{"type":"STRING","purpose":"USERNAME","value":"u"}]}`), nil
		case joined == "read --no-newline op://Work/API/credential":
			return []byte("api-token-1"), nil
		}
		return nil, errors.New(`op: "` + args[min(2, len(args)-1)] + `" isn't an item`)
	}
	return &calls
}

func TestOnePasswordForm(t *testing.T) {
	calls := fakeOp(t)
	c, err := Parse([]byte(`
accounts:
  - form: {1password: "op://Work/Gitea admin"}
  - name: override
    form: {user: alice, 1password: {item: abc123, account: my.1password.com}}
  - name: ops
    basic: {1password: abc123}
  - name: api
    bearer: {op: "op://Work/API/credential"}
`))
	if err != nil {
		t.Fatal(err)
	}
	a := c.Primary()
	if a.Name != "admin" || a.User() != "admin" || a.Password() != "op-pass-1" || a.ItemURL() != "https://git.example.com/user/login" {
		t.Fatalf("from the item: %q %q %q", a.User(), a.Password(), a.ItemURL())
	}
	if k, ok := a.TOTPKey(); !ok || k.Digits != 6 {
		t.Fatalf("the item's one-time password: %+v %v", k, ok)
	}
	if o := c.Find("override"); o.User() != "alice" || o.Password() != "op-pass-1" {
		t.Fatalf("given values win: %q %q", o.User(), o.Password())
	}
	if b := c.Find("ops"); b.User() != "admin" || b.Password() != "op-pass-1" {
		t.Fatalf("basic: %q %q", b.User(), b.Password())
	}
	if _, h := c.Find("api").Static(); h.Get("Authorization") != "Bearer api-token-1" {
		t.Fatalf("op read: %v", h)
	}
	// Read once: validating again doesn't ask op again.
	n := *calls
	if err := c.Validate(); err != nil || *calls != n {
		t.Fatalf("validated again: %v, %d calls after %d", err, *calls, n)
	}
	// The secrets are redacted like any other.
	if s := strings.Join(a.Secrets(), "|"); !strings.Contains(s, "op-pass-1") || !strings.Contains(s, "JBSWY3DP") {
		t.Fatalf("secrets: %s", s)
	}
}

func TestOnePasswordErrors(t *testing.T) {
	fakeOp(t)
	for doc, want := range map[string]string{ //nolint:gosec // test references, not credentials
		`accounts: [{form: {1password: missing}}]`:            `1password item missing: op: "missing" isn't an item`,
		`accounts: [{form: {1password: nopass}}]`:             "has no username or password",
		`accounts: [{bearer: {op: "op://Work/API/nope"}}]`:    "1Password secret op://Work/API/nope",
		`accounts: [{bearer: {op: "Work/API/credential"}}]`:   "not a 1Password secret reference",
		`accounts: [{bearer: {op: "op://x/y/z", env: HOME}}]`: "a secret is a string",
	} {
		if _, err := Parse([]byte(doc)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", doc, err, want)
		}
	}
}

func TestOnePasswordLegacy(t *testing.T) {
	fakeOp(t)
	c, err := Legacy(LegacyOptions{OnePassword: "abc123", OnePassword2: "op://Work/Gitea admin", User2: "bob"}) //nolint:gosec // item references, not credentials
	if err != nil {
		t.Fatal(err)
	}
	if c.Primary().User() != "admin" || c.Primary().Password() != "op-pass-1" || c.Second().User() != "bob" || c.Second().Password() != "op-pass-1" {
		t.Fatalf("%q %q", c.Primary().User(), c.Second().User())
	}
	if _, err := Legacy(LegacyOptions{OnePassword2: "abc123"}); err == nil {
		t.Error("a second item without a first account")
	}
}

func TestParseOnePassword(t *testing.T) {
	for in, want := range map[string]OnePassword{
		"abc123":          {Item: "abc123"},
		"Gitea admin":     {Item: "Gitea admin"},
		"op://Work/Gitea": {Item: "Gitea", Vault: "Work"},
		"op://Work/a/b":   {Item: "a/b", Vault: "Work"},
	} {
		if got := ParseOnePassword(in); got != want {
			t.Errorf("%q: %+v", in, got)
		}
	}
	if got := opMessage("[ERROR] 2026/12/12 21:40:24 \"x\" isn't an item. Specify the item with its UUID, name, or domain.\n"); got != `"x" isn't an item. Specify the item with its UUID, name, or domain.` {
		t.Errorf("message: %q", got)
	}
}
