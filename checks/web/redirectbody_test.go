package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// fetchPages requests each path through the scan's client (so the client
// records redirects and errors), and publishes the 2xx responses as pages.
type fetchPages struct{ paths []string }

func (fetchPages) Meta() engine.Meta {
	return engine.Meta{ID: "test.fetch", Name: "fetch", Description: "test fixture", Phase: engine.PhaseDiscovery}
}

func (f fetchPages) Run(ctx context.Context, env *engine.Env) error {
	for _, p := range f.paths {
		ex, err := env.HTTP.Get(ctx, env.Target.String()+strings.TrimPrefix(p, "/"))
		if err == nil && ex.Response.StatusCode < 300 {
			engine.Append(env.KB, facts.Pages, ex)
		}
	}
	return nil
}

// ordersPage is a page with a table of orders and a form: what an access
// check that redirects without stopping sends anyway.
func ordersPage() string {
	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html><head><title>Order history</title></head><body><h1>Order history</h1><table>`)
	for i := 1; i <= 12; i++ {
		fmt.Fprintf(&b, `<tr><td>Order %d</td><td>Shipped to 12 Example Street, Springfield</td><td>$%d.00</td></tr>`, 1000+i, 20+i)
	}
	b.WriteString(`</table><form method="post" action="/orders/cancel"><input name="order"><button>Cancel</button></form></body></html>`)
	return b.String()
}

// TestRedirectBody: a redirect to sign in that carries the page it guards
// is firm, one elsewhere tentative; redirects with their own short text,
// or a long body that's only a script, aren't reported.
func TestRedirectBody(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/orders/":
			w.Header().Set("Location", "/login?next=/orders/")
			w.WriteHeader(http.StatusFound)
			fmt.Fprint(w, ordersPage())
		case "/report":
			w.Header().Set("Location", "/report/done")
			w.WriteHeader(http.StatusSeeOther)
			fmt.Fprint(w, ordersPage())
		case "/moved":
			w.Header().Set("Location", "/new")
			w.WriteHeader(http.StatusMovedPermanently)
			fmt.Fprint(w, `<html><head><title>301 Moved Permanently</title></head><body><h1>Moved Permanently</h1><p>The document has moved <a href="/new">here</a>.</p></body></html>`)
		case "/spa":
			w.Header().Set("Location", "/login")
			w.WriteHeader(http.StatusFound)
			fmt.Fprint(w, `<html><body>Redirecting...<script>`+strings.Repeat("var x=1;", 400)+`</script></body></html>`)
		case "/books": // Laravel's own redirect text, to a long search URL
			to := "http://" + r.Host + "/search?term=yawast&" + strings.Repeat("filters%5Bupdated_after%5D=2026-01-15&tags%5B0%5D=yawast&", 12)
			w.Header().Set("Location", to)
			w.WriteHeader(http.StatusFound)
			e := strings.ReplaceAll(to, "&", "&amp;")
			fmt.Fprintf(w, `<!DOCTYPE html><html><head><meta charset="UTF-8" /><meta http-equiv="refresh" content="0;url='%s'" />`+
				`<title>Redirecting to %s</title></head><body>Redirecting to <a href="%s">%s</a>.</body></html>`, e, e, e, e)
		default:
			fmt.Fprint(w, `<html><body>home</body></html>`)
		}
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Passive, fetchPages{[]string{"/", "/orders/", "/report", "/moved", "/spa", "/books"}}, RedirectBody{})
	got := map[string]finding.Confidence{}
	for _, f := range enginetest.Find(rep, ruleRedirectPage) {
		got[strings.TrimPrefix(f.Location.URL, srv.URL)] = f.Confidence
		if f.Evidence.Data["title"] != "Order history" || f.Evidence.Data["forms"] != "1" {
			t.Errorf("evidence: %+v", f.Evidence.Data)
		}
	}
	if got["/orders/"] != finding.ConfidenceFirm || got["/report"] != finding.ConfidenceTentative || len(got) != 2 {
		t.Errorf("findings: %v", got)
	}
}
