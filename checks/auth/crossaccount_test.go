package auth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/httpx"
)

// crossRun is the comparison alone, with the second account's session
// given (CrossAccount signs it in through the browser).
type crossRun struct{ session *httpx.Session }

func (crossRun) Meta() engine.Meta { return CrossAccount{}.Meta() }

func (c crossRun) Run(ctx context.Context, env *engine.Env) error {
	crossCheck(ctx, env, c.session, "alice", "bob", nil)
	return nil
}

// TestCrossAccount: an order page any signed-in account is served (its
// list links each account's own) is reported; an invoice page that checks
// its owner, and a page both accounts are shown, aren't.
func TestCrossAccount(t *testing.T) {
	owner := map[string]string{"101": "alice", "202": "bob"}
	invoices := map[string]string{"5": "alice", "9": "bob"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := map[string]string{"A": "alice", "B": "bob"}[cookieValue(r, "sid")]
		if user == "" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		page := func(body string) {
			fmt.Fprint(w, "<html><body><nav>Signed in as "+user+"</nav>"+body+"</body></html>") //nolint:gosec // a test server
		}
		switch p := r.URL.Path; {
		case p == "/orders":
			var links string
			for id, o := range owner {
				if o == user {
					links += `<a href="/orders/` + id + `">Order ` + id + `</a>`
				}
			}
			page(links + ` <a href="/shared/handbook">Handbook</a>`)
		case strings.HasPrefix(p, "/orders/"):
			id := strings.TrimPrefix(p, "/orders/")
			page("<h1>Order " + id + "</h1><p>Ship to 12 Example Street</p>")
		case p == "/invoices":
			var links string
			for id, o := range invoices {
				if o == user {
					links += `<a href="/invoices/` + id + `">Invoice ` + id + `</a>`
				}
			}
			page(links)
		case strings.HasPrefix(p, "/invoices/"):
			id := strings.TrimPrefix(p, "/invoices/")
			if invoices[id] != user {
				http.NotFound(w, r)
				return
			}
			page("<h1>Invoice " + id + "</h1>")
		case p == "/shared/handbook":
			page("<h1>Handbook</h1>")
		}
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, signedInAs{&httpx.Session{Cookie: "sid=A", Secrets: []string{"A"}}},
		fetchPages{[]string{"/orders", "/invoices"}}, crossRun{session: &httpx.Session{Cookie: "sid=B", Secrets: []string{"B"}}})
	var got []string
	for _, f := range enginetest.Find(rep, ruleIDOR) {
		got = append(got, strings.TrimPrefix(f.Location.URL, srv.URL))
	}
	if len(got) != 1 || got[0] != "/orders/101" {
		t.Errorf("findings: %v", got)
	}
}

func cookieValue(r *http.Request, name string) string {
	if c, err := r.Cookie(name); err == nil {
		return c.Value
	}
	return ""
}

// signedInAs sets the scan's session, as auth.login does.
type signedInAs struct{ session *httpx.Session }

func (signedInAs) Meta() engine.Meta {
	return engine.Meta{ID: "test.session", Name: "session", Description: "test fixture", Phase: engine.PhaseRecon}
}

func (s signedInAs) Run(_ context.Context, env *engine.Env) error {
	env.HTTP.SetSession(s.session)
	return nil
}
