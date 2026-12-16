package auth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
)

// TestUseNotification: a sign-in page without a use notification is
// reported under nist-800-53 alone; one with a notice (in a banner or the
// page's text) isn't; a registration form isn't a sign-in.
func TestUseNotification(t *testing.T) {
	pages := map[string]string{
		"/plain": `<form method="post"><input name="user"><input type="password" name="pw"><button>Sign in</button></form>`,
		"/notice": `<div class="banner">You are accessing a U.S. Government information system. Use may be monitored.</div>` + "\n" +
			`<form method="post"><input name="user"><input type="password" name="pw"></form>`,
		"/register": `<form method="post"><input name="user"><input type="password" name="pw" autocomplete="new-password"></form>`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><body>" + pages[r.URL.Path] + "</body></html>"))
	}))
	defer srv.Close()
	form := func(path string, newPassword bool) facts.Form {
		u, _ := url.Parse(srv.URL + path)
		pw := htmlx.Field{Name: "pw", Type: "password"}
		if newPassword {
			pw.Autocomplete = "new-password"
		}
		return facts.Form{Page: u, Form: htmlx.Form{Action: u, Method: "POST", Fields: []htmlx.Field{{Name: "user", Type: "text"}, pw}}}
	}
	run := func(scheme string, forms ...facts.Form) []string {
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Passive, engine.Settings{Compliance: scheme},
			enginetest.Seed{Forms: forms}, UseNotification{})
		return enginetest.RuleIDs(rep)
	}
	if got := run("nist-800-53", form("/plain", false)); len(got) != 1 {
		t.Errorf("no notice: %v", got)
	}
	if got := run("pci-dss", form("/plain", false)); len(got) != 0 {
		t.Errorf("another scheme: %v", got)
	}
	if got := run("nist-800-53", form("/plain", false), form("/notice", false)); len(got) != 0 {
		t.Errorf("a notice on a sign-in page: %v", got)
	}
	if got := run("nist-800-53", form("/register", true)); len(got) != 0 {
		t.Errorf("a registration form: %v", got)
	}
	for text, want := range map[string]bool{
		"This system is for authorized use only.":                 true,
		"By logging in to this system you consent to monitoring.": true,
		"Welcome back! Please sign in.":                           false,
		"<script>var x='authorized use';</script>Sign in":         false,
	} {
		if hasNotice([]byte(text)) != want {
			t.Errorf("%q: %v", text, !want)
		}
	}
}
