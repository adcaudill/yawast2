package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func TestClientIP(t *testing.T) {
	for _, trusts := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip, _, _ := strings.Cut(r.RemoteAddr, ":")
			if v := r.Header.Get("X-Real-IP"); trusts && v != "" {
				ip = v
			}
			if r.URL.Path == "/info" {
				// Every header, as phpinfo() shows them: an echo, not trust.
				fmt.Fprintf(w, "<tr><td>REMOTE_ADDR</td><td>%s</td></tr>", ip) //nolint:gosec // a test server
				for k, v := range r.Header {
					fmt.Fprintf(w, "<tr><td>%s</td><td>%s</td></tr>", k, v[0])
				}
				return
			}
			fmt.Fprintf(w, `<html><body><p>Your address: %s</p><p>Build 10.2.33.41</p><a href="/info">info</a></body></html>`, ip) //nolint:gosec // a test server
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, fetchPages{[]string{"/info"}}, ClientIP{})
		fs := enginetest.Find(rep, ruleClientIPSpoofable)
		if trusts && (len(fs) != 1 || fs[0].Evidence.Data["headers"] != "X-Real-IP") {
			t.Errorf("trusting X-Real-IP: %+v", fs)
		}
		if !trusts && len(fs) != 0 {
			t.Errorf("the peer's address, or a header dump: %+v", fs)
		}
		srv.Close()
	}
}
