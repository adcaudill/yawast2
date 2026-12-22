package auth

import (
	"encoding/base64"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
)

func TestPasswordInStorage(t *testing.T) {
	t.Parallel()
	pw := "Correct-Horse-9"
	b64 := base64.StdEncoding.EncodeToString([]byte(`{"user":"a@example.com","pass":"` + pw + `"}`))
	stored := []browser.StorageEntry{
		{Area: "localStorage", Key: "theme", Value: "dark"},
		{Area: "localStorage", Key: "creds", Value: `{"email":"a@example.com","password":"` + pw + `"}`},
		{Area: "sessionStorage", Key: "remember", Value: b64},
		{Area: "sessionStorage", Key: "login", Value: `{"blob":"` + base64.RawURLEncoding.EncodeToString([]byte(pw)) + `"}`},
		{Area: "localStorage", Key: "q", Value: "p%3DCorrect-Horse-9"},
		{Area: "localStorage", Key: "other", Value: "Correct-Horse"},
	}
	got := holding(pw, stored)
	want := []string{"localStorage.creds", "sessionStorage.remember", "sessionStorage.login", "localStorage.q"}
	if !slices.Equal(got, want) {
		t.Errorf("holding = %v, want %v", got, want)
	}
	if got := holding("abc", []browser.StorageEntry{{Area: "localStorage", Key: "k", Value: "abcdef"}}); got != nil {
		t.Errorf("a short password matched: %v", got)
	}
}

func TestCodeBits(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		codes []string
		bits  string
		kind  string
		short bool
	}{
		{[]string{"1234"}, "13.3", "digits", true},
		{[]string{"123456"}, "19.9", "digits", false},
		{[]string{"a1b2"}, "20.7", "letters and digits", false},
		{[]string{"a1b"}, "15.5", "letters and digits", true},
		{[]string{"1a2b3", "f4e5d", "0c9b8", "7a6d5", "4e3f2"}, "20.0", "hexadecimal", false},
		{[]string{"1a2b", "f4e5", "0c9b", "7a6d", "4e3f"}, "16.0", "hexadecimal", true},
		{[]string{"ab12-cd34", "ef56-gh78"}, "41.4", "letters and digits", false},
		{[]string{"aB3dE"}, "29.8", "letters of both cases and digits", false},
	} {
		bits, kind := codeBits(tt.codes)
		if got := strconv.FormatFloat(bits, 'f', 1, 64); got != tt.bits || kind != tt.kind || (bits < minCodeBits) != tt.short {
			t.Errorf("%v: %s bits (%s), want %s (%s), short %v", tt.codes, got, kind, tt.bits, tt.kind, tt.short)
		}
	}
}

// A cookie signing in sets that says who the user is (Mattermost's
// MMUSERID) isn't a token when its value turns up in storage; the session
// cookie is.
func TestStoredTokenIdentifiers(t *testing.T) {
	in := &signedIn{session: &httpx.Session{Cookie: "MMAUTHTOKEN=s3ss10ns3ss10ns3ss10n; MMUSERID=u1s2e3r4i5d6u7s8e9r0abcd"}}
	if got := storedToken(`{"user":"u1s2e3r4i5d6u7s8e9r0abcd"}`, in); got != "" {
		t.Errorf("a user ID taken for a token: %q", got)
	}
	if got := storedToken(`{"t":"s3ss10ns3ss10ns3ss10n"}`, in); got != "the value of the session cookie MMAUTHTOKEN" {
		t.Errorf("the session cookie: %q", got)
	}
}

// TestOracleTokenRenewed: Gitea's dashboard, signed in all along, its CSRF
// token renewed minutes later (and its footer's timings changed), is the
// same signed-in page; a sign-in page in its place isn't.
func TestOracleTokenRenewed(t *testing.T) {
	t.Parallel()
	ex := func(code int, body string) *httpx.Exchange {
		return &httpx.Exchange{Response: &http.Response{StatusCode: code}, Body: []byte(body)}
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join("testdata", filepath.Clean(name)))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	before, after := read("gitea-dashboard-before.html"), read("gitea-dashboard-after.html")
	// The oracle's two fetches, a moment apart: only the timings differ.
	again := strings.Replace(before, "<strong>4ms</strong>", "<strong>3ms</strong>", 1)
	a, b := ex(200, before), ex(200, again)
	o := &oracle{cmp: inject.NewComparer(a, b), signedIn: a}
	if !o.isSignedIn(ex(200, after)) {
		t.Error("the dashboard with a renewed token read as signed out")
	}
	if o.isSignedIn(ex(200, `<html><body><form><input name="user_name"><input type="password"></form></body></html>`)) {
		t.Error("a sign-in page read as signed in")
	}
	if o.isSignedIn(ex(303, after)) {
		t.Error("a redirect read as signed in")
	}
}
