package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testPasskey(t *testing.T) (*PasskeyKey, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	k := &PasskeyKey{RPID: "app.example.com", CredentialID: []byte("cred-id-0001"), PrivateKey: der, UserHandle: []byte("uh-1"), UserName: "alice"}
	b, err := json.Marshal(k.File()) //nolint:gosec // a test passkey
	if err != nil {
		t.Fatal(err)
	}
	return k, string(b)
}

func TestPasskeyFile(t *testing.T) {
	k, raw := testPasskey(t)
	got, err := ParsePasskey(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.RPID != k.RPID || string(got.CredentialID) != string(k.CredentialID) || string(got.UserHandle) != "uh-1" || got.UserName != "alice" {
		t.Fatalf("round trip: %+v", got)
	}
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaDER, _ := x509.MarshalPKCS8PrivateKey(rsaKey)
	for name, mutate := range map[string]func(*PasskeyFile){
		"version":    func(f *PasskeyFile) { f.Version = 2 },
		"credential": func(f *PasskeyFile) { f.CredentialID = "" },
		"key b64":    func(f *PasskeyFile) { f.PrivateKey = "%%%" },
		"key rsa":    func(f *PasskeyFile) { f.PrivateKey = base64.StdEncoding.EncodeToString(rsaDER) },
		"rp id":      func(f *PasskeyFile) { f.RPID = "https://app.example.com" },
	} {
		f := k.File()
		mutate(&f)
		b, _ := json.Marshal(f) //nolint:gosec // a test passkey
		if _, err := ParsePasskey(string(b)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParsePasskey("not json"); err == nil || !strings.Contains(err.Error(), "yawast passkey file") {
		t.Errorf("not JSON: %v", err)
	}
}

func TestParsePasskeyAccount(t *testing.T) {
	_, raw := testPasskey(t)
	file := filepath.Join(t.TempDir(), "alice.passkey.json")
	if err := os.WriteFile(file, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Parse([]byte(fmt.Sprintf(`
accounts:
  - passkey: {credential: {file: %s}, url: /login}
  - name: twofactor
    form: {user: bob, password: pw, passkey: {file: %s}}
`, file, file)))
	if err != nil {
		t.Fatal(err)
	}
	a := c.Primary()
	if a.Name != "alice" || a.Kind() != KindPasskey || !a.Browser() || !a.Renewable() || a.User() != "alice" || a.LoginURL() != "/login" {
		t.Fatalf("passkey account: %s %q %q", a.Kind(), a.Name, a.LoginURL())
	}
	if _, ok := c.Find("twofactor").PasskeyKey(); !ok {
		t.Fatal("form's second-factor passkey")
	}
	k, _ := a.PasskeyKey()
	if s := strings.Join(a.Secrets(), "|"); !strings.Contains(s, k.File().PrivateKey) || !strings.Contains(s, raw) {
		t.Fatal("the passkey file and its private key aren't among the secrets")
	}
	for doc, want := range map[string]string{
		`accounts: [{passkey: {user: a}}]`:                                                                 "passkey needs credential",
		`accounts: [{passkey: {credential: "{}"}}]`:                                                        "version is 0",
		`accounts: [{form: {user: a, password: b, passkey: "x"}}]`:                                         "form passkey",
		fmt.Sprintf(`accounts: [{passkey: {credential: {file: %s}}, form: {user: a, password: b}}]`, file): "one sign-in method",
	} {
		if _, err := Parse([]byte(doc)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v (want %q)", doc, err, want)
		}
	}
}
