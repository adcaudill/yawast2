package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var ccpTestSum = regexp.MustCompile(`^::\$\(\((\d+)-(\d+)\)\)$`)

// TestTrendnet: a ping page whose address a shell works out is reported;
// one that pings the text, always succeeds, or asks for a sign-in isn't.
func TestTrendnet(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name   string
		result func(addr string) bool
		signIn bool
		want   int
	}{
		{"shell", func(a string) bool {
			m := ccpTestSum.FindStringSubmatch(a)
			if m == nil {
				return false
			}
			x, _ := strconv.Atoi(m[1])
			y, _ := strconv.Atoi(m[2])
			return x-y == 1
		}, false, 1},
		{"newline", func(a string) bool { return a == "::2\nping6 -c 1 ::1" }, false, 1},
		{"text", func(string) bool { return false }, false, 0},
		{"always succeeds", func(string) bool { return true }, false, 0},
		{"sign-in", nil, true, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			var ok atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Server", "jjhttpd v0.1.0")
				switch {
				case r.URL.Path != "/ping.ccp":
					fmt.Fprint(w, "<html><title>TRENDNET | modelName | Login</title></html>")
				case c.signIn:
					fmt.Fprint(w, "<script>location.replace('login.asp');</script>")
				case r.FormValue("ccp_act") == "ping_v6":
					ok.Store(c.result(r.FormValue("ping_addr")))
					fmt.Fprint(w, `<?xml version="1.0"?><root></root>`)
				case ok.Load():
					fmt.Fprint(w, "<root><ping_result>success</ping_result></root>")
				default:
					fmt.Fprint(w, "<root><ping_result>fail</ping_result></root>")
				}
			}))
			defer srv.Close()
			rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, Trendnet{})
			if got := len(enginetest.Find(rep, ruleCCPPing)); got != c.want {
				t.Errorf("%d findings, want %d", got, c.want)
			}
		})
	}
}
