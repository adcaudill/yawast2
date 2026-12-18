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

// metabaseSite is a set-up Metabase still showing its setup token; fixed
// refuses validation once set up.
func metabaseSite(fixed bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/session/properties":
			fmt.Fprint(w, `{"setup-token":"33dfbeaa-b873-4b2d-b0b2-a078d94b70d0","has-user-setup":true,"version":{"tag":"v0.46.6"}}`)
		case "/api/setup/validate":
			w.WriteHeader(http.StatusBadRequest)
			if fixed {
				fmt.Fprint(w, "Instance already initialized")
				return
			}
			fmt.Fprint(w, `{"message":"Hmm, we couldn't connect to the database."}`)
		default:
			fmt.Fprint(w, "<html>Metabase</html>")
		}
	})
}

func TestMetabase(t *testing.T) {
	t.Parallel()
	for _, fixed := range []bool{false, true} {
		srv := httptest.NewServer(metabaseSite(fixed))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, Metabase{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleMetabaseToken
		if got == fixed {
			t.Errorf("fixed %v: %v", fixed, rep.Findings)
		}
	}
}

func TestMetabaseGeoJSON(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/session/properties":
				fmt.Fprint(w, `{"setup-token":"abc","has-user-setup":false,"version":{"tag":"v0.40.4"}}`)
			case "/api/geojson":
				if vulnerable && r.URL.Query().Get("url") == "file:/etc/passwd" {
					fmt.Fprint(w, "root:x:0:0:root:/root:/bin/ash\n")
					return
				}
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, "You don't have permissions to do that.")
			default:
				fmt.Fprint(w, "<html>Metabase</html>")
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, Metabase{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleMetabaseGeoJSON
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
