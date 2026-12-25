package nosqli_test

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adcaudill/xenon"

	"github.com/adcaudill/yawast2/checks/inject/nosqli"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
)

func point(t *testing.T, base, method, path, name, value string, loc inject.Location, extra url.Values) inject.Point {
	t.Helper()
	u, err := url.Parse(base + path)
	if err != nil {
		t.Fatal(err)
	}
	p := inject.Point{Method: method, URL: u, Name: name, Value: value, Location: loc}
	if loc == inject.LocForm {
		p.Body = url.Values{name: {value}}
		for k, v := range extra {
			p.Body[k] = v
		}
	}
	return p
}

// where simulates a $where expression "this.name == '<input>'" over three
// documents: a quote that breaks it is a SyntaxError, conditions evaluate,
// and sleep(ms) under a fresh guard delays once.
func where(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query().Get("name")
	if strings.Count(strings.ReplaceAll(v, `\'`, ""), "'")%2 == 1 {
		http.Error(w, "SyntaxError: '' literal not terminated before end of script", http.StatusInternalServerError)
		return
	}
	if m := regexp.MustCompile(`sleep\((\d+)\)`).FindStringSubmatch(v); m != nil {
		ms, _ := strconv.Atoi(m[1])
		time.Sleep(time.Duration(ms) * time.Millisecond)
	}
	match := strings.HasPrefix(v, "alpha")
	if m := regexp.MustCompile(`&& '(\d+)'=='(\d+)$`).FindStringSubmatch(v); m != nil {
		match = match && m[1] == m[2]
	}
	if match {
		fmt.Fprint(w, "<ul><li>alpha</li></ul>")
		return
	}
	fmt.Fprint(w, "<ul></ul><p>"+html.EscapeString("none")+"</p>")
}

func TestNoSQLInjection(t *testing.T) {
	x := httptest.NewServer(xenon.New(xenon.Options{}))
	defer x.Close()
	app := httptest.NewServer(http.HandlerFunc(where))
	defer app.Close()

	seed := enginetest.Seed{Points: []inject.Point{
		point(t, x.URL, "GET", "/nosql/catalog", "category", "tools", inject.LocQuery, nil),
		point(t, x.URL, "GET", "/safe/nosql/catalog", "category", "tools", inject.LocQuery, nil),
		point(t, x.URL, "POST", "/nosql/login", "username", "guest", inject.LocForm, url.Values{"password": {"guest"}}),
		point(t, x.URL, "POST", "/safe/nosql/login", "username", "guest", inject.LocForm, url.Values{"password": {"guest"}}),
		point(t, app.URL, "GET", "/where", "name", "alpha", inject.LocQuery, nil),
	}}
	rep := enginetest.RunWith(t, x.URL+"/", engine.Intrusive, engine.Settings{TimeDelay: time.Second}, seed, nosqli.Check{})
	got := map[string]string{}
	for _, f := range rep.Findings {
		u, _ := url.Parse(f.Location.URL)
		got[u.Path+" "+f.Location.Parameter] = f.Evidence.Data["technique"]
		if f.Evidence.Data["technique"] == "operator" && len(f.Evidence.Diff) == 0 {
			t.Error("the operator finding doesn't record what changed")
		}
	}
	want := map[string]string{
		"/nosql/catalog category": "operator error",
		"/nosql/login username":   "operator",
		"/where name":             "javascript error",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q, want %q", k, got[k], v)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("false positive: %s %s", k, got[k])
		}
	}
}

// TestNoSQLPath: $where built from a path segment (Juice Shop's
// /rest/track-order/:id): no operators there, but the JavaScript tests.
func TestNoSQLPath(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := url.PathUnescape(strings.TrimPrefix(r.URL.EscapedPath(), "/track-order/"))
		if strings.Count(strings.ReplaceAll(id, `\'`, ""), "'")%2 == 1 {
			http.Error(w, "SyntaxError: Invalid or unexpected token", http.StatusInternalServerError)
			return
		}
		fmt.Fprint(w, `{"status":"success","data":[]}`)
	}))
	defer app.Close()
	u, _ := url.Parse(app.URL + "/track-order/1")
	seed := enginetest.Seed{Points: []inject.Point{{Method: "GET", URL: u, Location: inject.LocPath, Segment: 2, Name: "path[track-order/{}]", Value: "1"}}}
	rep := enginetest.RunWith(t, app.URL+"/", engine.Intrusive, engine.Settings{TimeDelay: time.Second}, seed, nosqli.Check{})
	if len(rep.Findings) != 1 || rep.Findings[0].Evidence.Data["technique"] != "javascript error" {
		t.Errorf("findings: %+v", rep.Findings)
	}
}

// TestPayloadsThatCanArrive: an operator answered as the value itself ends
// that test at once, and an input that loses its quotes gets no JavaScript
// that needs one.
func TestPayloadsThatCanArrive(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var ops, quotes int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("q")
		mu.Lock()
		if strings.Contains(r.URL.RawQuery, "%24eq") || strings.Contains(r.URL.RawQuery, "%24ne") {
			ops++
		}
		if strings.Contains(v, "'") && !strings.Contains(v, "<") { // not the shared probe
			quotes++
		}
		mu.Unlock()
		fmt.Fprint(w, "you asked for ", html.EscapeString(strings.ReplaceAll(v, "'", "")))
	}))
	t.Cleanup(srv.Close)
	seed := enginetest.Seed{Points: []inject.Point{point(t, srv.URL, "GET", "/s", "q", "alice", inject.LocQuery, nil)}}
	enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{TimeDelay: time.Second}, seed, nosqli.Check{})
	if ops > 2 || ops == 0 {
		t.Errorf("%d operator requests, want one $ne and one $eq", ops)
	}
	if quotes > 0 {
		t.Errorf("%d payloads with a quote the input removes", quotes)
	}
}
