package auth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
)

type fetchPages struct{ paths []string }

func (fetchPages) Meta() engine.Meta {
	return engine.Meta{ID: "test.fetch", Name: "fetch", Description: "test fixture", Phase: engine.PhaseDiscovery}
}

func (f fetchPages) Run(ctx context.Context, env *engine.Env) error {
	for _, p := range f.paths {
		if ex, err := env.HTTP.Get(ctx, env.Target.String()+strings.TrimPrefix(p, "/")); err == nil {
			engine.Append(env.KB, facts.Pages, ex)
		}
	}
	return nil
}

// TestPasswordReturned: a profile filling in the password (HTML-escaped)
// and an API returning it (JSON-escaped) are reported, with the password
// redacted from the evidence; a masked field, and a response to a request
// that carried the password (an echo), aren't.
func TestPasswordReturned(t *testing.T) {
	const pw = `s3cret&"pass`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/profile":
			fmt.Fprintf(w, `<form><input type="password" name="pw" value="%s"></form>`, `s3cret&amp;&#34;pass`)
		case "/api/me":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"user":"alice","password":"s3cret&\"pass"}`)
		case "/safe/profile":
			fmt.Fprint(w, `<form><input type="password" name="pw" value=""></form>`)
		case "/echo":
			fmt.Fprint(w, "you searched for "+r.URL.Query().Get("q")) //nolint:gosec // a test server echoing the query
		}
	}))
	defer srv.Close()
	settings := engine.Settings{Auth: authcfg.Accounts(authcfg.FormLogin("alice", pw, ""))}
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Passive, settings,
		fetchPages{[]string{"/profile", "/api/me", "/safe/profile", "/echo?q=s3cret%26%22pass"}}, PasswordReturned{})
	got := map[string]string{}
	for _, f := range enginetest.Find(rep, rulePasswordReturned) {
		got[strings.TrimPrefix(f.Location.URL, srv.URL)] = f.Evidence.Data["found_as"]
		if f.Evidence.Response == nil || strings.Contains(f.Evidence.Response.Body, "s3cret") {
			t.Errorf("password in the evidence: %+v", f.Evidence.Response)
		}
	}
	if got["/profile"] != "HTML-escaped" || got["/api/me"] != "JSON-escaped" || len(got) != 2 {
		t.Errorf("findings: %v", got)
	}

	// Without a sign-in, nothing.
	rep = enginetest.Run(t, srv.URL+"/", engine.Passive, fetchPages{[]string{"/profile"}}, PasswordReturned{})
	if fs := enginetest.Find(rep, rulePasswordReturned); len(fs) != 0 {
		t.Errorf("without a sign-in: %+v", fs)
	}
}
