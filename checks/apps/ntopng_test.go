package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestNtopng: a Lua page that answers when padded with ./ (103 times, as
// in vulhub's image) and asked as .css is reported; one that always sends
// to the login isn't.
func TestNtopng(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if vulnerable && r.RequestURI == "/lua/"+strings.Repeat("%2e%2f", 103)+"as_stats.lua.css" {
				fmt.Fprint(w, "<html><head><title>ntopng - Autonomous Systems</title></head></html>")
				return
			}
			if strings.HasPrefix(r.URL.Path, "/lua/login.lua") {
				fmt.Fprint(w, "<html><head><title>Welcome to ntopng</title></head></html>")
				return
			}
			w.Header().Set("Location", "/lua/login.lua?referer="+r.URL.Path)
			w.WriteHeader(http.StatusFound)
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, Ntopng{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleNtopngBypass)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
