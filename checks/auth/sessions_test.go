package auth

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
)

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
