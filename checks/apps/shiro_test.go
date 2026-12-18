package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// shiroSite guards /admin/ (a redirect to /login) and, vulnerable, reads
// /yawast/..;/admin/... as Spring does after Shiro has passed it.
func shiroSite(vulnerable bool, old ...bool) http.Handler {
	pre11 := len(old) > 0 && old[0] // before 1.1.0: /./ passes too
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.EscapedPath()
		http.SetCookie(w, &http.Cookie{Name: "JSESSIONID", Value: "1", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		switch {
		case p == "/":
			fmt.Fprint(w, `<html><a href="/admin/settings">Settings</a></html>`)
		case p == "/login":
			fmt.Fprint(w, `<html><form><input name="password" type="password"></form></html>`)
		case strings.HasPrefix(p, "/admin/"):
			http.Redirect(w, r, "/login", http.StatusFound)
		case (vulnerable && strings.HasPrefix(p, "/yawast/..;/admin/")) || (pre11 && strings.HasPrefix(p, "/./admin/")):
			fmt.Fprint(w, "<html><h1>Administration</h1></html>")
		default:
			http.Redirect(w, r, "/login", http.StatusFound)
		}
	})
}

func TestShiroBypass(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(shiroSite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 10}, ShiroBypass{})
		srv.Close()
		got := false
		for _, f := range rep.Findings {
			got = got || f.RuleID == ruleShiroBypass
		}
		if got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
	// Shiro before 1.1.0 passes both: the older flaw is reported.
	srv := httptest.NewServer(shiroSite(true, true))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 10}, ShiroBypass{})
	if len(rep.Findings) != 1 || rep.Findings[0].RuleID != ruleShiroDot {
		t.Errorf("Shiro 1.0: %v", rep.Findings)
	}
}
