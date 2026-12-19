package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestZabbixSetup: a setup.php that serves the database form to a cookie
// of {"step":6} is reported; one that shows only the last step isn't.
func TestZabbixSetup(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/":
				fmt.Fprint(w, `<html><title>Zabbix</title><a href="zabbix.php?action=dashboard.view">x</a> Zabbix SIA</html>`)
			case "/setup.php":
				c, err := r.Cookie("zbx_session")
				switch {
				case err != nil:
					fmt.Fprint(w, "<html>You are not logged in</html>")
				case vulnerable:
					fmt.Fprint(w, `<html>Configure DB connection <input type="text" name="database" value="zabbix"></html>`)
				default:
					_ = c
					fmt.Fprint(w, "<html>Congratulations! You have successfully installed Zabbix frontend.</html>")
				}
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 2}, ZabbixSetup{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleZabbixSetup)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
