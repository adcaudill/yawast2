package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var unifiTestSleep = regexp.MustCompile(`^yw[a-z]{8}\$\(sleep (\d+)\)$`)

// TestUniFiOS: the page reached around the sign-in is reported, and its
// command; a console that refuses the path, or needs no sign-in at all (not
// set up yet), isn't.
func TestUniFiOS(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name                       string
		follows, signIn, shell     bool
		reportBypass, reportSleeps bool
	}{
		{"vulnerable", true, true, true, true, true},
		{"no shell", true, true, false, true, false},
		{"fixed", false, true, false, false, false},
		{"not set up", true, false, true, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _, _ := strings.Cut(r.RequestURI, "?")
				through := raw == unifiPublic+strings.TrimPrefix(unifiUpdate, "/")
				switch {
				case raw == "/":
					fmt.Fprint(w, "<html><head><title>UniFi OS</title></head></html>")
				case through && !c.follows:
					w.WriteHeader(http.StatusBadRequest)
				case raw == unifiUpdate && c.signIn:
					w.WriteHeader(http.StatusUnauthorized)
				case through || raw == unifiUpdate:
					name := r.URL.Query().Get("pkg_name")
					if name == "" {
						fmt.Fprint(w, `{"code":-3,"error":"The provided parameters are invalid., query param pkg_name required\n"}`)
						return
					}
					if m := unifiTestSleep.FindStringSubmatch(name); m != nil && c.shell {
						n, _ := strconv.Atoi(m[1])
						time.Sleep(time.Duration(n) * time.Second)
					}
					fmt.Fprint(w, `{"code":-3,"error":"An error occurred on the server."}`)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, UniFiOS{})
			if got := len(enginetest.Find(rep, ruleUniFiAround)) == 1; got != c.reportBypass {
				t.Errorf("bypass reported %v", got)
			}
			if got := len(enginetest.Find(rep, ruleUniFiExec)) == 1; got != c.reportSleeps {
				t.Errorf("command reported %v", got)
			}
		})
	}
}
