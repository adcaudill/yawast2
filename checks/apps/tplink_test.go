package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var tplinkTestCountry = regexp.MustCompile(`^\$\(sleep (\d+)\)$`)

// TestTPLink: a router that runs the country stored before is reported, and
// gets its own back; one that refuses to write it isn't, and another
// server's isn't touched.
func TestTPLink(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, home, set    string
		fixed, want, asked bool
	}{
		{"vulnerable", "/webpages/index.html", `{"country":"US"}`, false, true, true},
		{"no country set", "/webpages/index.html", `""`, false, true, true},
		{"fixed", "/webpages/index.html", `{"country":"US"}`, true, false, true},
		{"another page", "/webpages/index.html", `["US"]`, false, false, false},
		{"another server", "/index.html", `{"country":"US"}`, false, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			stored, asked := "start", false
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				switch {
				case r.URL.Path == "/":
					fmt.Fprintf(w, `<html><head><meta http-equiv="refresh" content="0; URL=%s" /></head></html>`, c.home)
				case r.URL.Path != tplinkCountry || q.Get("form") != "country":
					http.NotFound(w, r)
				case q.Get("operation") == "read":
					fmt.Fprintf(w, `{"success":true,"data":%s}`, c.set)
				case c.fixed:
					asked = true
					fmt.Fprint(w, `{"errorcode":"no such callback","success":false}`)
				default:
					asked = true
					testSleep(tplinkTestCountry, stored)
					stored = q.Get("country")
					w.WriteHeader(http.StatusInternalServerError)
				}
			}))
			rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{TimeDelay: time.Second}, recon.Root{}, TPLink{})
			srv.Close()
			if got := len(enginetest.Find(rep, ruleTPLinkCountry)) == 1; got != c.want || asked != c.asked {
				t.Errorf("reported %v, asked %v", got, asked)
			}
			back := map[string]string{`""`: "", `{"country":"US"}`: "US"}[c.set]
			if c.want && stored != back {
				t.Errorf("left the country as %q, want %q", stored, back)
			}
		})
	}
}
