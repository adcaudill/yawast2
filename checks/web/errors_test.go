package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// prober stands in for active checks: it requests URLs that fail.
type prober struct{ urls []string }

func (prober) Meta() engine.Meta {
	return engine.Meta{ID: "test.prober", Name: "prober", Description: "test", Phase: engine.PhaseActive}
}

func (p prober) Run(ctx context.Context, env *engine.Env) error {
	for _, u := range p.urls {
		if _, err := env.HTTP.Get(ctx, u); err != nil {
			return err
		}
	}
	return nil
}

const mysqlError = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near"

func TestErrors(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<a href="/a">a</a><a href="/b">b</a><a href="/db">db</a><a href="/app.js">js</a><a href="/elmah.axd">e</a>`)
	})
	trace := "<pre>Traceback (most recent call last):\n  File \"/srv/app.py\", line 3, in x</pre>"
	// The same error on two pages is one finding.
	mux.HandleFunc("/a", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500); fmt.Fprint(w, trace) })
	mux.HandleFunc("/b", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500); fmt.Fprint(w, trace) })
	// A database error on a normal page is reported.
	mux.HandleFunc("/db", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<p>"+mysqlError+"</p>") })
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `throw "java.lang.NullPointerException"`)
	})
	mux.HandleFunc("/elmah.axd", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "System.NullReferenceException: Object reference not set")
	})
	// Probe-only errors: a Ruby trace (reported) and a PostgreSQL error (left
	// to the SQL injection check).
	mux.HandleFunc("/probe-ruby", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(500)
		fmt.Fprint(w, "app/controllers/x.rb:12:in `show'")
	})
	// A 400 with a stack trace, as frameworks answer malformed input.
	mux.HandleFunc("/probe-400", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(400)
		fmt.Fprint(w, "<pre>Traceback (most recent call last):\n  File \"/srv/api.py\", line 9, in parse</pre>")
	})
	mux.HandleFunc("/probe-db", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(500)
		fmt.Fprint(w, "org.postgresql.util.PSQLException: ERROR")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 10, MaxDepth: 2},
		prober{urls: []string{srv.URL + "/probe-ruby?x=1", srv.URL + "/probe-db?x=1", srv.URL + "/probe-400?x=1"}}, Errors{})

	got := map[string]map[string]string{}
	for _, f := range rep.Findings {
		got[f.Evidence.Data["platform"]] = f.Evidence.Data
	}
	// Two pages, and the probe's 400.
	if d := got["Python"]; d["responses"] != "3" || d["triggered_by"] != "page" {
		t.Errorf("python: %v", d)
	}
	if d := got["MySQL"]; d["triggered_by"] != "page" {
		t.Errorf("mysql on a page should be reported: %v", d)
	}
	if d := got["Ruby"]; d["triggered_by"] != "probe" {
		t.Errorf("ruby probe error: %v", d)
	}
	for _, p := range []string{"PostgreSQL", "Java", "ASP.Net"} {
		if d, ok := got[p]; ok {
			t.Errorf("%s should not be reported: %v", p, d)
		}
	}
	if len(got) != 3 {
		t.Errorf("platforms: %v", got)
	}
}

// TestErrorsPlaceholder: a form's example of a value (OpenProject's LDAP
// form) isn't an error.
func TestErrorsPlaceholder(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		body string
		want bool
	}{
		{`<span>The distinguished name of the system user. <br> Example: uid=openproject,ou=system,dc=example,dc=com </span>`, true},
		{`<span>e.g. uid=admin,ou=people,dc=corp,dc=local</span>`, true},
		{`<input id="bind_dn" name="bind_dn" value="" placeholder="uid=Search,ou=x,dc=mydomain,dc=com">`, true},
		{`<p>LDAP bind failed for uid=admin,ou=people,dc=corp,dc=local</p>`, false},
	} {
		i := strings.Index(tt.body, "uid=")
		end := strings.IndexAny(tt.body[i:], " <\"") + i
		if got := placeholder(tt.body, tt.body[i:end]); got != tt.want {
			t.Errorf("%s: got %v", tt.body, got)
		}
	}
}

// TestErrorsPlaceholderPage: a form whose input shows an LDAP DN as its
// placeholder (Gitea's authentication source form), crawled and checked as
// a scan does, isn't a detailed error.
func TestErrorsPlaceholderPage(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><head><style>.x{color:red}</style><script>var a = 1;</script></head><body><form method="post" action="/auths/new">
<div class="ldap field"><label for="bind_dn">Bind DN</label>
<input id="bind_dn" name="bind_dn" value="" placeholder="cn=Search,dc=mydomain,dc=com"></div></form></body></html>`)
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 2}, Errors{})
	if f := enginetest.Find(rep, ruleDetailedError); len(f) != 0 {
		t.Errorf("a placeholder reported: %+v", f[0].Evidence.Data)
	}
}
