package auth

import (
	"encoding/base64"
	"slices"
	"strconv"
	"testing"

	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/httpx"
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
