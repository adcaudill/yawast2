package ssti_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/inject/ssti"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
)

// propertyPathSleep is the delay a field name's SpEL index asks for.
var propertyPathSleep = regexp.MustCompile(`^username\[#this\.getClass\(\)\.forName\('java\.lang\.Thread'\)\.sleep\((\d+)\)\]$`)

// TestPropertyPath: a form field sent under its name with a SpEL index that
// sleeps, and answered that much later (Spring Data Commons' property
// paths, CVE-2018-1273), is reported; a form that ignores unknown names
// isn't.
func TestPropertyPath(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Add("Set-Cookie", "JSESSIONID=8E0A0C1D2B3C4D5E6F708192A3B4C5D6; Path=/; HttpOnly")
			if r.Method != http.MethodPost {
				_, _ = w.Write([]byte("<html>users</html>"))
				return
			}
			_ = r.ParseForm()
			for k := range r.PostForm {
				if m := propertyPathSleep.FindStringSubmatch(k); m != nil && vulnerable {
					ms, _ := strconv.Atoi(m[1])
					time.Sleep(time.Duration(ms) * time.Millisecond)
					http.Error(w, "error", http.StatusInternalServerError)
					return
				}
			}
			w.Header().Set("Location", "/users")
			w.WriteHeader(http.StatusFound)
		}))
		u, _ := url.Parse(srv.URL + "/users")
		pt := inject.Point{Method: "POST", URL: u, Location: inject.LocForm, Name: "username", Value: "a",
			Body: url.Values{"username": {"a"}, "password": {"b"}}}
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{TimeDelay: time.Second},
			recon.Root{}, enginetest.Seed{Points: []inject.Point{pt}}, ssti.Check{})
		srv.Close()
		found := false
		for _, f := range rep.Findings {
			if f.RuleID == "inject.el" && f.Evidence.Data["technique"] == "property-path delay" && f.Location.Parameter == "username" {
				found = true
			}
		}
		if found != vulnerable {
			t.Errorf("vulnerable %v: reported %v (%v)", vulnerable, found, rep.Findings)
		}
	}
}
