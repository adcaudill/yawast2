package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
)

// csrfSite serves forms with tokens, each checked differently:
// /ignore never checks it, /present checks it only when sent, /bound checks
// it against a cookie set with the page, /strict rejects every submission,
// and /delete must never be submitted.
func csrfSite(deletes *atomic.Int32) http.Handler {
	var mu sync.Mutex
	issued := map[string]string{} // cookie -> token
	n := 0
	mux := http.NewServeMux()
	form := func(w http.ResponseWriter, action, token, extra string) {
		fmt.Fprintf(w, `<html><body><form method="post" action="%s"><input type="hidden" name="csrf_token" value="%s">`+
			`<input name="email"><input type="submit" value="%s"></form></body></html>`, action, token, extra)
	}
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<a href="/ignore">a</a><a href="/present">b</a><a href="/bound">c</a><a href="/strict">d</a><a href="/delete">e</a>`+
			`<a href="/get-only">f</a><a href="/stale">g</a>`)
	})
	// /get-only's form posts somewhere that doesn't take POSTs (405).
	for _, path := range []string{"/ignore", "/present", "/bound", "/strict", "/delete", "/get-only", "/stale"} {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, _ *http.Request) {
			mu.Lock()
			n++
			sid, tok := fmt.Sprintf("sid%d", n), fmt.Sprintf("tok%016dabcdef", n)
			issued[sid] = tok
			mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "form_sid", Value: sid, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
			label := "Save"
			if path == "/delete" {
				label = "Delete my account"
			}
			form(w, path, tok, label)
		})
	}
	saved := func(w http.ResponseWriter) { fmt.Fprint(w, "<p>Saved.</p>") }
	bad := func(w http.ResponseWriter) { http.Error(w, "Invalid CSRF token", http.StatusForbidden) }
	mux.HandleFunc("POST /ignore", func(w http.ResponseWriter, _ *http.Request) { saved(w) })
	// /stale rejects every token as DVWA does one that another page load
	// in the session replaced: it redirects, and the page it leads to
	// says why. A submission without one is shown the form again.
	mux.HandleFunc("POST /stale", func(w http.ResponseWriter, r *http.Request) {
		if r.PostFormValue("csrf_token") == "" {
			form(w, "/stale", "tok", "Save")
			return
		}
		http.Redirect(w, r, "/notice", http.StatusFound)
	})
	mux.HandleFunc("GET /notice", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "<div class=\"message\">CSRF token is incorrect</div>")
	})
	mux.HandleFunc("POST /present", func(w http.ResponseWriter, r *http.Request) {
		if t := r.PostFormValue("csrf_token"); t != "" && !strings.HasPrefix(t, "tok") {
			bad(w)
			return
		}
		saved(w)
	})
	mux.HandleFunc("POST /bound", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("form_sid")
		mu.Lock()
		ok := err == nil && issued[c.Value] != "" && issued[c.Value] == r.PostFormValue("csrf_token")
		mu.Unlock()
		if !ok {
			bad(w)
			return
		}
		saved(w)
	})
	mux.HandleFunc("POST /strict", func(w http.ResponseWriter, _ *http.Request) { bad(w) })
	mux.HandleFunc("POST /delete", func(w http.ResponseWriter, _ *http.Request) { deletes.Add(1); saved(w) })
	return mux
}

func TestCSRFValidation(t *testing.T) {
	t.Parallel()
	var deletes atomic.Int32
	srv := httptest.NewServer(csrfSite(&deletes))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 10}, CSRFValidation{})
	got := map[string]string{}
	for _, f := range rep.Findings {
		got[strings.TrimPrefix(f.Location.URL, srv.URL)] = f.Evidence.Data["accepted"]
	}
	want := map[string]string{"/ignore": "altered, removed", "/present": "removed"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("findings: %v, want %v", got, want)
	}
	if deletes.Load() != 0 {
		t.Errorf("the delete form was submitted %d times", deletes.Load())
	}
}

// TestCSRFValidationRefusedForm: a form whose real token's submission comes
// back as the form with a field's error (Symfony checks the token with the
// fields, and Kimai's template shows only the fields' errors) isn't
// reported: a bad token is answered the same, and says nothing.
func TestCSRFValidationRefusedForm(t *testing.T) {
	t.Parallel()
	const form = `<form method="post" action="/invoice/edit/10"><input type="hidden" name="f[_token]" value="tok123456789abcdef">` +
		`<input name="f[paymentDate]" value=""><button>Save</button></form>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/":
			fmt.Fprint(w, `<html><body><a href="/invoice/edit/10">Edit</a></body></html>`)
		case r.Method == http.MethodPost:
			// Any token: the date isn't one, and only that error is shown.
			fmt.Fprint(w, `<html><body>`+strings.Replace(form, `name="f[paymentDate]"`, `class="form-control is-invalid" name="f[paymentDate]"`, 1)+
				`<div class="invalid-feedback">This value is not a valid date.</div></body></html>`)
		default:
			fmt.Fprint(w, `<html><body>`+form+`</body></html>`)
		}
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 10}, CSRFValidation{})
	if fs := enginetest.Find(rep, "http.csrf.token-not-validated"); len(fs) != 0 {
		t.Errorf("a form its own token couldn't submit was reported: %+v", fs[0].Location)
	}
}

// capturedJSON seeds a JSON request the site's script made with a cookie.
type capturedJSON struct{ base string }

func (capturedJSON) Meta() engine.Meta {
	return engine.Meta{ID: "test.captured-json", Name: "captured JSON", Description: "test fixture", Phase: engine.PhaseDiscovery}
}

func (c capturedJSON) Run(_ context.Context, env *engine.Env) error {
	engine.Append(env.KB, facts.APIRequests, browser.Request{Method: http.MethodPost, URL: c.base + "/api/cart",
		ContentType: "application/json", Body: `{"item":"apple","qty":1}`, Cookie: "session=abc", Page: c.base + "/",
		Headers: map[string]string{"Content-Type": "application/json"}, Status: 200})
	return nil
}

// TestCSRFJSONAsText: an API that reads JSON whatever its content type
// (FastAPI before 0.65.2) is reported; one that refuses text/plain isn't.
func TestCSRFJSONAsText(t *testing.T) {
	for _, lax := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/cart" || r.Method != http.MethodPost {
				fmt.Fprint(w, "<html><body>shop</body></html>")
				return
			}
			if c, err := r.Cookie("session"); err != nil || c.Value != "abc" {
				http.Error(w, `{"detail":"no session"}`, http.StatusUnauthorized)
				return
			}
			if !lax && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				http.Error(w, `{"detail":"value is not a valid dict"}`, http.StatusUnprocessableEntity)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"added":"apple","qty":1}`)
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, capturedJSON{base: srv.URL}, CSRFValidation{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleCSRFJSONAsText)) == 1; got != lax {
			t.Errorf("reads JSON whatever its type %v: reported %v", lax, got)
		}
	}
}
