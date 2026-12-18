package apps

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var supervisorArg = regexp.MustCompile(`<string>/tmp/([^<]+)</string>`)

// supervisorSite is Supervisor's web interface; vulnerable resolves the
// walk.
func supervisorSite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Medusa/1.12")
		if r.URL.Path != "/RPC2" {
			fmt.Fprint(w, "<html><head><title>Supervisor Status</title></head></html>")
			return
		}
		b, _ := io.ReadAll(r.Body)
		if m := supervisorArg.FindSubmatch(b); vulnerable && m != nil {
			fmt.Fprintf(w, "<methodResponse><params><param><value><string>%s</string></value></param></params></methodResponse>", m[1])
			return
		}
		fmt.Fprint(w, "<methodResponse><fault><value><string>UNKNOWN_METHOD</string></value></fault></methodResponse>")
	})
}

func TestSupervisor(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(supervisorSite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, Supervisor{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleSupervisor
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
