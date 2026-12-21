package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// crushFTPSite answers as CrushFTP with build on its login page; bypass
// takes the AWS4 header as crushadmin's sign-in, binding the cookie.
func crushFTPSite(build string, bypass bool, loggedOut *bool) http.Handler {
	var mu sync.Mutex
	sessions := map[string]bool{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/WebInterface/login.html":
			fmt.Fprintf(w, `<html><title>CrushFTP WebInterface</title><script src="/WebInterface/x.js?v=%s"></script></html>`, build)
		case "/WebInterface/function/":
			c, _ := r.Cookie("CrushAuth")
			if c == nil {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if bypass && strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=crushadmin/") {
				sessions[c.Value] = true
				panic(http.ErrAbortHandler) // the connection drops
			}
			switch r.URL.Query().Get("command") {
			case "logout":
				delete(sessions, c.Value)
				*loggedOut = true
				fmt.Fprint(w, `<commandResult><response>Logged out.</response></commandResult>`)
			case "getUsername":
				if sessions[c.Value] {
					fmt.Fprint(w, `<loginResult><response>success</response><username>crushadmin</username></loginResult>`)
					return
				}
				fmt.Fprint(w, `<loginResult><response>failure</response></loginResult>`)
			}
		default:
			http.NotFound(w, r)
		}
	})
}

func TestCrushFTP(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		build  string
		bypass bool
		level  engine.Intrusiveness
		want   string
	}{
		{"11.W.660-2025_03_13_07_52", true, engine.Safe, "[app.crushftp.cve-2025-31161:firm app.crushftp.cve-2025-54309:firm]"},
		{"11.W.660-2025_03_13_07_52", true, engine.Intrusive, "[app.crushftp.cve-2025-31161:certain app.crushftp.cve-2025-54309:firm]"},
		{"11.W.743-2025_06_18_15_08", false, engine.Intrusive, "[app.crushftp.cve-2025-54309:firm]"},
		{"w08j-a11u", false, engine.Intrusive, "[]"},
		{"w08j-a11u", true, engine.Intrusive, "[app.crushftp.cve-2025-31161:certain]"}, // the build hidden, the bypass proven
	} {
		var loggedOut bool
		srv := httptest.NewServer(crushFTPSite(tt.build, tt.bypass, &loggedOut))
		rep := enginetest.Run(t, srv.URL+"/", tt.level, CrushFTP{})
		srv.Close()
		var got []string
		for _, f := range rep.Findings {
			got = append(got, f.RuleID+":"+f.Confidence.String())
			if f.Confidence.String() == "certain" && (!loggedOut || f.Evidence.Data["signed_out"] != "yes") {
				t.Errorf("%s: the session wasn't signed out", tt.build)
			}
		}
		slices.Sort(got)
		if fmt.Sprint(got) != tt.want {
			t.Errorf("%s bypass %v level %v: %v, want %s", tt.build, tt.bypass, tt.level, got, tt.want)
		}
	}
}
