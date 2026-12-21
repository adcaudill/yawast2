package apps

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestZabbixSAML: a Zabbix whose index_sso.php signs in the user a forged
// cookie's saml_data names is reported, and the session signed out; one
// that refuses it isn't; one without SAML isn't asked.
func TestZabbixSAML(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name            string
		saml, forgeable bool
	}{{"vulnerable", true, true}, {"fixed", true, false}, {"no saml", false, true}} {
		var mu sync.Mutex
		live := map[string]bool{}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			cookie, _ := r.Cookie("zbx_session")
			switch r.URL.Path {
			case "/index_sso.php":
				if !c.saml {
					t.Errorf("%s: asked without SAML", c.name)
				}
				raw, _ := base64.StdEncoding.DecodeString(cookie.Value)
				if c.forgeable && strings.Contains(string(raw), `"username_attribute":"Admin"`) {
					live["s1"] = true
					http.SetCookie(w, &http.Cookie{Name: "zbx_session", Value: "s1", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
					http.Redirect(w, r, "zabbix.php?action=dashboard.view", http.StatusFound)
					return
				}
				fmt.Fprint(w, "<html>You are not logged in</html>")
			case "/zabbix.php":
				if cookie != nil && live[cookie.Value] {
					fmt.Fprint(w, `<html><title>Zabbix: Dashboard</title><a title="Sign out" href="#signout">Sign out</a></html>`)
					return
				}
				fmt.Fprint(w, "<html>You are not logged in</html>")
			default:
				if r.URL.Query().Get("reconnect") == "1" && cookie != nil {
					delete(live, cookie.Value)
					http.Redirect(w, r, "index.php", http.StatusFound)
					return
				}
				sso := ""
				if c.saml {
					sso = `<a href="index_sso.php">Sign in with Single Sign-On (SAML)</a>`
				}
				fmt.Fprintf(w, `<html><title>Zabbix</title><form action="index.php">%s</form></html>`, sso)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, ZabbixSAML{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleZabbixSAML)) == 1; got != (c.saml && c.forgeable) {
			t.Errorf("%s: reported %v", c.name, got)
		}
		if len(live) != 0 {
			t.Errorf("%s: sessions left %v", c.name, live)
		}
	}
}
