package discovery

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/inject"
)

// allPoints lists every point, with its source's kind.
type allPoints struct{ got *[]string }

func (allPoints) Meta() engine.Meta {
	return engine.Meta{ID: "test.all-points", Name: "points", Description: "test fixture", Phase: engine.PhaseActive}
}

func (c allPoints) Run(_ context.Context, env *engine.Env) error {
	for _, p := range engine.Slice(env.KB, facts.Points) {
		kind, _, _ := strings.Cut(p.Source, "@")
		s := kind + ": " + p.Method + " " + p.URL.Path + " " + string(p.Location) + " " + p.Name + "=" + p.Value
		if p.Escaped {
			s += " (escaped)"
		}
		*c.got = append(*c.got, s)
	}
	return nil
}

// TestScriptedForms presses forms a script sends on a page the server
// renders, and learns what the script fills in, sending none of it.
func TestScriptedForms(t *testing.T) {
	if browser.Find("") == "" {
		t.Skip("no browser")
	}
	t.Parallel()
	var sent atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<!DOCTYPE html><html><body><h1>Tools</h1><p>Look things up in the old system.</p>
<form id="h" action="/api/header" method="post"><input name="region" id="region" value="north">
<input type="button" value="Look up" onclick="post('h', {'Region-Code': document.getElementById('region').value}, 'q=1')"></form>
<form id="n" action="/api/name" method="post"><input name="column" id="column" value="price">
<button type="button" onclick="post('n', {}, document.getElementById('column').value + '=asc')">Sort</button></form>
<form id="c" action="/api/cookie" method="post"><input name="view" value="list">
<input type="button" value="Set" onclick="document.cookie = 'layout=wide; path=/'"><input type="submit" value="Go"></form>
<form id="d" action="/api/delete-all" method="post"><input name="which" value="x"><input type="button" value="Delete all records" onclick="post('d', {}, 'a=1')"></form>
<script>function post(id, headers, body) {
  headers['Content-Type'] = 'application/x-www-form-urlencoded'; headers['X-CSRF-Token'] = 'abc';
  fetch(document.getElementById(id).action, {method: 'POST', headers: headers, body: body});
}</script></body></html>`)
	})
	mux.HandleFunc("POST /api/", func(_ http.ResponseWriter, _ *http.Request) { sent.Add(1) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	var got []string
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, Crawl{MaxPages: 5}, ScriptedForms{}, allPoints{got: &got})
	for _, want := range []string{
		"scripted-form: POST /api/header header Region-Code=north",
		"scripted-form: POST /api/name body-form-name price=price",
		"scripted-form: POST /api/cookie cookie layout=wide",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("no point %q in %q", want, got)
		}
	}
	for _, p := range got {
		if strings.HasPrefix(p, "scripted-form:") && (strings.Contains(p, "delete") || strings.Contains(p, "CSRF")) {
			t.Errorf("point %q", p)
		}
	}
	// The four that ask whether the cookie is URL-decoded.
	if n := sent.Load(); n > 4 {
		t.Errorf("%d requests to the forms' addresses, want the cookie's four", n)
	}
	if obs := enginetest.Observations(rep, "injection.scripted-forms"); len(obs) != 1 {
		t.Errorf("observations: %+v", obs)
	}
}

// TestFormInputs: the cookies and headers a POST form's answer depends on,
// and whether a cookie's value is URL-decoded.
func TestFormInputs(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		for k, v := range map[string]string{"plain": "north", "coded": "south", "written": "a%3Db"} {
			http.SetCookie(w, &http.Cookie{Name: k, Value: v, Path: "/"}) //nolint:gosec // a test site
		}
		fmt.Fprint(w, `<html><form action="/go" method="post"><input type="submit" value="Go"></form>
<form action="/note" method="post"><input name="text" value="hi"><input type="submit" value="Add"></form></html>`)
	})
	names := map[string]string{"north": "North", "south": "South", "a=b": "Both"}
	mux.HandleFunc("POST /go", func(w http.ResponseWriter, r *http.Request) {
		for _, k := range []string{"plain", "coded", "written"} {
			c, err := r.Cookie(k)
			if err != nil {
				continue
			}
			v := c.Value
			if k != "plain" {
				v, _ = url.QueryUnescape(v)
			}
			fmt.Fprintf(w, "<p>%s</p>\n", names[v])
		}
	})
	mux.HandleFunc("POST /note", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<p>Noted, from %q</p>", r.Referer())
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	for _, level := range []engine.Intrusiveness{engine.Safe, engine.Intrusive} {
		var got []string
		enginetest.Run(t, srv.URL+"/", level, recon.Root{}, Crawl{MaxPages: 5}, Inputs{}, allPoints{got: &got})
		got = slices.DeleteFunc(got, func(s string) bool { return !strings.HasPrefix(s, "input: ") })
		slices.Sort(got)
		want := []string{"input: POST /go cookie coded=south (escaped)", "input: POST /go cookie plain=north",
			"input: POST /go cookie written=a=b (escaped)", "input: POST /note header Referer="}
		if level == engine.Safe {
			want = nil
		}
		if !slices.Equal(got, want) {
			t.Errorf("%v: points %q, want %q", level, got, want)
		}
	}
}

// bodies lists the body each form point is sent with.
type bodies struct{ got map[string]string }

func (bodies) Meta() engine.Meta {
	return engine.Meta{ID: "test.bodies", Name: "bodies", Description: "test fixture", Phase: engine.PhaseActive}
}

func (c bodies) Run(_ context.Context, env *engine.Env) error {
	for _, p := range facts.InjectionPoints(env) {
		if p.Location == inject.LocForm {
			c.got[p.Name] = p.Body.Encode()
		}
	}
	return nil
}

// TestSubmitLink: a form sent by a link, whose script sets the hidden field
// the page needs to do anything (OpenEMR's reports), is tested with that
// field set; one that deletes isn't pressed.
func TestSubmitLink(t *testing.T) {
	if browser.Find("") == "" {
		t.Skip("no browser")
	}
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path != "/" {
			return
		}
		fmt.Fprint(w, `<!DOCTYPE html><html><body><script>var x = 1;</script>
<form id="f" action="/report" method="post"><input type="hidden" name="refresh" id="refresh" value=""><input type="hidden" name="kind" value="all">
<input name="code"><select name="kinds[]" multiple><option value="1">One</option></select><a href="#" onclick="document.getElementById('refresh').value='wipe';document.getElementById('f').submit()">Clear all</a>
<a href="#" onclick="document.getElementById('refresh').value='true';document.getElementById('f').submit()">Refresh</a></form></body></html>`)
	}))
	defer srv.Close()
	got := bodies{map[string]string{}}
	enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, Crawl{MaxPages: 5}, ScriptedForms{}, got)
	// With --param, the form's other fields still count.
	one := bodies{map[string]string{}}
	enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{Params: []string{"kinds[]"}}, recon.Root{}, Crawl{MaxPages: 5}, ScriptedForms{}, one)
	if b := one.got["kinds[]"]; len(one.got) != 1 || !strings.Contains(b, "refresh=true") {
		t.Errorf("with --param: %v", one.got)
	}
	if b := got.got["code"]; !strings.Contains(b, "refresh=true") || !strings.Contains(b, "kind=all") {
		t.Errorf("body %q", b)
	}
	// A list with nothing chosen isn't sent by the page, but is tested.
	if b := got.got["kinds[]"]; !strings.Contains(b, "refresh=true") {
		t.Errorf("the list's body %q", b)
	}
}
