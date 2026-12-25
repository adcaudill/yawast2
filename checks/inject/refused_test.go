package inject_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/inject/cmdi"
	"github.com/adcaudill/yawast2/checks/inject/code"
	"github.com/adcaudill/yawast2/checks/inject/ldapi"
	"github.com/adcaudill/yawast2/checks/inject/xmlinj"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
)

// TestRefusingAddress: each check with a long list of payloads sends fewer
// to an address that refuses every value than to one that takes them, but
// some, and names it in the report. A sign-in, which refuses too, gets them
// all.
func TestRefusingAddress(t *testing.T) {
	t.Parallel()
	for _, c := range []engine.Check{cmdi.Check{}, code.Check{}, ldapi.Check{}, xmlinj.Check{}} {
		t.Run(c.Meta().ID, func(t *testing.T) {
			t.Parallel()
			var mu sync.Mutex
			got := map[string]int{}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				got[r.URL.Path]++
				mu.Unlock()
				if r.URL.Path != "/takes" {
					w.WriteHeader(http.StatusUnauthorized)
				}
				fmt.Fprint(w, "a page")
			}))
			t.Cleanup(srv.Close)
			point := func(path string, more url.Values) inject.Point {
				u, _ := url.Parse(srv.URL + path)
				body := url.Values{"user": {"alice"}}
				for k, v := range more {
					body[k] = v
				}
				return inject.Point{Method: "POST", URL: u, Location: inject.LocForm, Name: "user", Value: "alice", Body: body}
			}
			seed := enginetest.Seed{Points: []inject.Point{point("/takes", nil), point("/refuses", nil), point("/login", url.Values{"password": {"x"}})}}
			rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{TimeDelay: time.Second}, seed, c)
			// Four of the requests are the test of the address itself.
			if n := got["/refuses"] - 4; n >= got["/takes"] || n < 4 {
				t.Errorf("%d requests to the refusing address, %d to the one that takes the value", n, got["/takes"])
			}
			// (One of those to the other is the test of it, answered 200.)
			if got["/login"] < got["/takes"]-1 {
				t.Errorf("%d requests to the sign-in, want %d", got["/login"], got["/takes"]-1)
			}
			var notes string
			for _, r := range rep.Checks {
				notes += strings.Join(r.Notes, "\n")
			}
			if !strings.Contains(notes, "POST /refuses") || strings.Contains(notes, "/login") {
				t.Errorf("notes: %s", notes)
			}
		})
	}
}
