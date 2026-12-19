package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestAdminerSSRF: an Adminer whose error shows what the Elasticsearch
// driver fetched (4.7.8) is reported, through its session's sign-in and
// redirect; one showing only the status line (4.7.9) isn't.
func TestAdminerSSRF(t *testing.T) {
	const form = `<form method="post"><select name='auth[driver]'><option value="server">MySQL` +
		`<option value="elastic">Elasticsearch</select><input name="auth[server]"></form>`
	for _, vuln := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, _ := r.Cookie("adminer_sid")
			switch {
			case r.Method == http.MethodPost && c != nil && r.PostFormValue("auth[driver]") == "elastic":
				http.SetCookie(w, &http.Cookie{Name: "adminer_key", Value: "k"}) //nolint:gosec // a test server
				http.Redirect(w, r, "/?elastic="+r.PostFormValue("auth[server]"), http.StatusFound)
			case r.URL.Query().Get("elastic") != "" && c != nil:
				msg := "Invalid credentials. HTTP/1.1 404 Not Found"
				if vuln {
					msg = "&lt;title&gt;Example Domain&lt;/title&gt;"
				}
				fmt.Fprintf(w, "<div class='error'>%s</div>%s", msg, form)
			default:
				http.SetCookie(w, &http.Cookie{Name: "adminer_sid", Value: "s"}) //nolint:gosec // a test server
				fmt.Fprint(w, form)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, AdminerSSRF{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleAdminerSSRF)) == 1; got != vuln {
			t.Errorf("vulnerable %v: found %v", vuln, got)
		}
	}
}
