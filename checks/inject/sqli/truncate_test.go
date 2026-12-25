package sqli_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/inject/sqli"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
)

// TestNoTruncationInWrites: a form whose request may write (POST) never
// gets a payload that ends the statement early (a comment or a second
// statement), which would drop an UPDATE's WHERE; a GET still does.
func TestNoTruncationInWrites(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var posted, got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if r.Method == http.MethodPost {
			posted = append(posted, r.PostFormValue("name"))
		} else {
			got = append(got, r.URL.Query().Get("q"))
		}
		mu.Unlock()
		fmt.Fprint(w, "saved")
	}))
	defer srv.Close()
	seed := enginetest.Seed{Points: []inject.Point{
		point(t, srv.URL, "POST", "/profile", "name", "alice"),
		point(t, srv.URL, "GET", "/search", "q", "alice"),
	}}
	enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{TimeDelay: time.Second}, seed, sqli.Check{})
	truncating := func(v string) bool {
		return strings.Contains(v, "--") || strings.HasSuffix(v, "#") || strings.Contains(v, ";")
	}
	sawGET := false
	for _, v := range got {
		sawGET = sawGET || truncating(v)
	}
	if !sawGET {
		t.Error("no truncating payload reached the GET point")
	}
	for _, v := range posted {
		// The shared character probe (facts.Survival) holds every one of
		// them, among letters and quotes that parse as no statement.
		if truncating(v) && !strings.ContainsAny(v, "<") {
			t.Errorf("a truncating payload in a POST: %q", v)
		}
	}
	if len(posted) < 10 {
		t.Errorf("only %d POST payloads", len(posted))
	}
}

func point(t *testing.T, base, method, path, name, value string) inject.Point {
	t.Helper()
	u, err := url.Parse(base + path)
	if err != nil {
		t.Fatal(err)
	}
	p := inject.Point{Method: method, URL: u, Name: name, Value: value, Location: inject.LocQuery}
	if method == http.MethodPost {
		p.Location, p.Body = inject.LocForm, url.Values{name: {value}}
	}
	return p
}
