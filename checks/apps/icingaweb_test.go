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

// TestIcingaWeb: a library route that serves /etc/passwd is reported; one
// that answers 404 isn't.
func TestIcingaWeb(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/":
				http.Redirect(w, r, "/authentication/login", http.StatusFound)
			case "/authentication/login":
				fmt.Fprint(w, `<html><head><title>Icinga Web 2 Login</title><link href="/css/icinga.min.css"></head></html>`)
			case "/" + icingaThirdparty:
				if vulnerable {
					fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\n")
					return
				}
				http.NotFound(w, r)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 3}, IcingaWeb{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleIcingaWebFile)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
