package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// teamcitySite is TeamCity; vulnerable forwards a missing page's jsp.
func teamcitySite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("TeamCity-Node-Id", "MAIN_SERVER")
		switch {
		case r.RequestURI == "/res/../admin/diagnostic.jsp":
			if !vulnerable {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			fmt.Fprint(w, `<html><div id="diagnosticDetails">Debug Logging</div></html>`)
		case r.URL.Path == "/app/rest/server", r.URL.Path == "/admin/diagnostic.jsp":
			w.WriteHeader(http.StatusUnauthorized)
		case strings.HasPrefix(r.URL.Path, "/yw") && r.URL.RawQuery == "jsp=/app/rest/server;.jsp":
			if !vulnerable {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, "Access denied")
				return
			}
			fmt.Fprint(w, `<?xml version="1.0"?><server version="2023.11.3 (build 147512)" versionMajor="2023"/>`)
		default:
			fmt.Fprint(w, "<html><title>Log in to TeamCity</title></html>")
		}
	})
}

func TestTeamCity(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(teamcitySite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, TeamCity{})
		srv.Close()
		got := map[string]bool{}
		for _, f := range rep.Findings {
			got[f.RuleID] = true
		}
		if got[ruleTeamCityBypass] != vulnerable || got[ruleTeamCityTraversal] != vulnerable || len(rep.Findings) != len(got) {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}

// TestTeamCityRPC2: a token path with /RPC2 answered by the REST API (405)
// where it's refused without is reported; one refused both ways isn't.
func TestTeamCityRPC2(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("TeamCity-Node-Id", "MAIN_SERVER")
			switch {
			case r.URL.Path == "/":
				fmt.Fprint(w, "<html><title>TeamCity</title></html>")
			case strings.HasSuffix(r.URL.Path, "/RPC2") && vulnerable:
				w.WriteHeader(http.StatusMethodNotAllowed)
				fmt.Fprint(w, "Not supported request. Metadata: Allow:[DELETE,POST,OPTIONS]")
			default:
				http.Error(w, "Authentication required", http.StatusUnauthorized)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, TeamCity{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleTeamCityRPC2)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}

// TestTeamCityVersion: the login page's version gates CVE-2026-63077
// (fixed in 2025.11.7 and 2026.1.3) and CVE-2026-136858 (2026.1.7, 2026.2.3,
// 2026.3); a page without one reports neither.
func TestTeamCityVersion(t *testing.T) {
	t.Parallel()
	both := "[" + ruleTeamCityAgent + " " + ruleTeamCityXStream + "]"
	agent := "[" + ruleTeamCityAgent + "]"
	for version, want := range map[string]string{
		"2023.11.3": both, "2025.11.6": both, "2025.11.7": agent, "2026.1": both, "2026.1.2": both,
		"2026.1.3": agent, "2026.1.6": agent, "2026.1.7": "[]", "2026.2": agent, "2026.2.2": agent,
		"2026.2.3": "[]", "2026.3": "[]", "2026.3.1": "[]", "": "[]",
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("TeamCity-Node-Id", "MAIN_SERVER")
			if r.URL.Path == "/app/rest/server" || r.URL.Path == "/admin/diagnostic.jsp" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			footer := ""
			if version != "" {
				footer = `<span class="greyNote version">Version: ` + version + ` (build 222647)</span>`
			}
			fmt.Fprint(w, "<html><title>Log in to TeamCity</title>"+footer+"</html>")
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, TeamCity{})
		srv.Close()
		var got []string
		for _, f := range rep.Findings {
			got = append(got, f.RuleID)
		}
		slices.Sort(got)
		if fmt.Sprint(got) != want {
			t.Errorf("%q: %v, want %s", version, got, want)
		}
	}
}
