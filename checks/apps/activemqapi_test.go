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

// activemqConsole is ActiveMQ 6's console; open answers Jolokia without
// credentials (with an Origin).
func activemqConsole(open bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !open {
			w.Header().Set("WWW-Authenticate", `basic realm="ActiveMQRealm"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/index.html", http.StatusFound)
		case "/api/jolokia/version":
			if r.Header.Get("Origin") == "" {
				fmt.Fprint(w, `{"error":"Origin null is not allowed"}`)
				return
			}
			fmt.Fprint(w, `{"request":{"type":"version"},"value":{"agent":"2.0.0-M4","protocol":"7.2"},"status":200}`)
		default:
			fmt.Fprint(w, "<html><title>localhost : ActiveMQ Console</title></html>")
		}
	})
}

func TestActiveMQAPI(t *testing.T) {
	t.Parallel()
	for _, open := range []bool{true, false} {
		srv := httptest.NewServer(activemqConsole(open))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, ActiveMQAPI{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleActiveMQAPI
		if got != open {
			t.Errorf("open %v: %v", open, rep.Findings)
		}
	}
}
