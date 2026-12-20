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

// TestOFBizDataFile: Work With Data Files through forgotPassword, where
// asked directly it is the login page, is reported; an OFBiz that wants a
// login for the view either way isn't.
func TestOFBizDataFile(t *testing.T) {
	t.Parallel()
	const login = `<html><head><title>OFBiz: Web Tools: Login</title></head><body>Powered by <a href="http://ofbiz.apache.org">Apache OFBiz.</a></body></html>`
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.SetCookie(w, &http.Cookie{Name: "OFBiz.Visitor", Value: "1", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
			switch r.URL.Path {
			case "/webtools/control/forgotPassword/viewdatafile":
				if vulnerable {
					fmt.Fprint(w, `<html><head><title>OFBiz: Web Tools: Work With Data Files</title></head><body>Permission Error. Apache OFBiz.</body></html>`)
					return
				}
				fmt.Fprint(w, `<html><head><title>500 Internal error</title></head><body>An active login is required for view with name [viewdatafile]. Apache OFBiz.</body></html>`)
			default:
				fmt.Fprint(w, login)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, OFBizDataFile{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleOFBizDataFile)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
