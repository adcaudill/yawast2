package facts

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
)

const someUUID = "11111111-2222-4333-8444-555555555555"

// TestRefused: an address is refusing when nothing the input holds changes
// its answer; not when a value of the right kind does, when the answer
// depends on the value, or when it's a sign-in.
func TestRefused(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.FormValue("q")
		switch r.URL.Path {
		case "/gone", "/login":
			w.WriteHeader(map[string]int{"/gone": 404, "/login": 401}[r.URL.Path])
			fmt.Fprint(w, `{"error":"no"}`)
		case "/number":
			if q != "1" {
				w.WriteHeader(400)
			}
		case "/quote":
			w.WriteHeader(400)
			if q == "" {
				fmt.Fprint(w, "the search needs something to look for, so say what it is you want to find in here, in full")
			}
		case "/uuid", "/record", "/loose":
			switch {
			case r.URL.Path == "/record" && q != someUUID:
				w.WriteHeader(404)
				fmt.Fprint(w, `{"error":"no record with that uuid"}`)
			case r.URL.Path == "/uuid" && !uuid.MatchString(q), r.URL.Path == "/loose" && !strings.HasPrefix(q, someUUID):
				w.WriteHeader(422)
				fmt.Fprint(w, `{"detail":[{"type":"uuid_parsing","msg":"Input should be a valid UUID"}]}`)
			}
		case "/fails":
			w.WriteHeader(500)
		}
	}))
	t.Cleanup(srv.Close)
	client, err := httpx.New(httpx.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	at := func(path string, loc inject.Location, body url.Values) inject.Point {
		u, _ := url.Parse(srv.URL + path)
		p := inject.Point{Method: "GET", URL: u, Location: loc, Name: "q", Value: "test", Body: body}
		if loc == inject.LocForm {
			p.Method = "POST"
		}
		return p
	}
	byID := func(path string) inject.Point {
		p := at(path, inject.LocQuery, nil)
		p.Value = someUUID
		return p
	}
	for _, c := range []struct {
		name string
		p    inject.Point
		want bool
	}{
		{"always 404", at("/gone", inject.LocQuery, nil), true},
		{"a header", at("/gone", inject.LocHeader, nil), false},
		{"takes a number", at("/number", inject.LocQuery, nil), false},
		{"answers by the value", at("/quote", inject.LocQuery, nil), false},
		{"server error", at("/fails", inject.LocQuery, nil), false},
		{"a sign-in", at("/login", inject.LocForm, url.Values{"q": {"a"}, "password": {"b"}}), false},
		{"takes only a UUID", byID("/uuid"), true},
		{"looks the UUID up", byID("/record"), false},
		{"takes what starts with a UUID", byID("/loose"), false},
		{"always 401", at("/login", inject.LocForm, url.Values{"q": {"a"}}), true},
	} {
		env := &engine.Env{HTTP: client, KB: engine.NewKB()}
		if got := Refused(context.Background(), env, c.p); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
		env.Settings.Stack = "off"
		if Refused(context.Background(), env, c.p) {
			t.Errorf("%s: with --stack off", c.name)
		}
	}
}
