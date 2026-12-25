package sqli_test

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/inject/sqli"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
)

// TestPayloadsThatCanArrive: an input that loses its quotes gets no
// payload that needs one, and an address that refuses every value gets a
// few, a delay among them, and is named in the report; an address that
// takes the value gets them all.
func TestPayloadsThatCanArrive(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	got := map[string][]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("q")
		mu.Lock()
		got[r.URL.Path] = append(got[r.URL.Path], v)
		mu.Unlock()
		switch r.URL.Path {
		case "/strips":
			fmt.Fprint(w, "you asked for ", html.EscapeString(strings.ReplaceAll(v, "'", "")))
		case "/refuses":
			http.Error(w, "no such thing", http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	seed := enginetest.Seed{Points: []inject.Point{
		point(t, srv.URL, "GET", "/strips", "q", "alice"),
		point(t, srv.URL, "GET", "/refuses", "q", "alice"),
		point(t, srv.URL, "GET", "/takes", "q", "alice"),
	}}
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{TimeDelay: time.Second}, seed, sqli.Check{})
	count := func(p, sub string) (n int) {
		for _, v := range got[p] {
			if strings.Contains(v, sub) && !strings.Contains(v, "<") { // not the shared probe
				n++
			}
		}
		return n
	}
	if n := count("/strips", "'"); n > 0 {
		t.Errorf("%d payloads with a quote the input removes", n)
	}
	if count("/strips", `"`) == 0 {
		t.Error("no payload with the quote it keeps")
	}
	few, all := len(got["/refuses"]), len(got["/takes"])
	if few*2 > all || count("/refuses", "SLEEP(") == 0 || count("/refuses", "'") == 0 {
		t.Errorf("%d requests to the refusing address, %d to the other: %q", few, all, got["/refuses"])
	}
	named := false
	for _, c := range rep.Checks {
		for _, n := range c.Notes {
			named = named || strings.Contains(n, "GET /refuses") && !strings.Contains(n, "/takes")
		}
	}
	if !named {
		t.Error("the report doesn't name the address that got a short set")
	}
}
