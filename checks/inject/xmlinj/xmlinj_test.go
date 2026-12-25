package xmlinj_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"sync"
	"testing"

	"github.com/adcaudill/xenon"

	"github.com/adcaudill/yawast2/checks/inject/xmlinj"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
)

func TestXMLInjection(t *testing.T) {
	x := httptest.NewServer(xenon.New(xenon.Options{}))
	defer x.Close()
	var pts []inject.Point
	for _, c := range []struct{ path, name, value string }{
		{"/staff", "name", "alice"}, {"/safe/staff", "name", "alice"},
		{"/notes", "note", "leave"}, {"/safe/notes", "note", "leave"},
		{"/card-preview", "greeting", "Hi"}, {"/safe/card-preview", "greeting", "Hi"},
		{"/greet", "name", "guest"}, // reflected (HTML-encoded), not XML
	} {
		u, _ := url.Parse(x.URL + c.path + "?" + url.Values{c.name: {c.value}}.Encode())
		pts = append(pts, inject.Point{Method: "GET", URL: u, Location: inject.LocQuery, Name: c.name, Value: c.value})
	}
	rep := enginetest.Run(t, x.URL+"/", engine.Safe, enginetest.Seed{Points: pts}, xmlinj.Check{})
	got := map[string]string{}
	for _, f := range rep.Findings {
		u, _ := url.Parse(f.Location.URL)
		got[u.Path] = f.RuleID + " " + f.Evidence.Data["technique"]
	}
	want := map[string]string{
		"/staff":        "inject.xpath error",
		"/notes":        "inject.xinclude file included",
		"/card-preview": "inject.xslt evaluation",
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

// TestXPathLengthLimit: a field that refuses more than so many characters
// isn't XPath (Kimai's postcode: the false condition was one longer).
func TestXPathLengthLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if len(r.FormValue("postcode")) > 20 {
			fmt.Fprint(w, "<p>This value is too long.</p>")
			return
		}
		fmt.Fprint(w, "<p>Saved.</p><p>Thank you for your address.</p>")
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL + "/address?postcode=test")
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, enginetest.Seed{Points: []inject.Point{
		{Method: "GET", URL: u, Location: inject.LocQuery, Name: "postcode", Value: "test"}}}, xmlinj.Check{})
	if f := enginetest.Find(rep, "inject.xpath"); len(f) > 0 {
		t.Errorf("a length limit reported: %+v", f[0].Evidence.Data)
	}
}

// TestXPathRounds: a condition is found, and never sent twice in the same
// words: a page that shows something made of the value (a color from its
// hash) that matches the original by chance would match again.
func TestXPathRounds(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	sent := map[string]int{}
	condition := regexp.MustCompile(`^ann' and (\d+)-count\(/\*\)=(\d+) and 'a'='a$`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		found := q == "ann"
		if m := condition.FindStringSubmatch(q); m != nil {
			mu.Lock()
			sent[q]++
			mu.Unlock()
			a, _ := strconv.Atoi(m[1])
			b, _ := strconv.Atoi(m[2])
			found = a-1 == b
		}
		if found {
			fmt.Fprint(w, "<p>Ann, second floor</p>")
			return
		}
		fmt.Fprint(w, "<p>Nobody by that name</p>")
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL + "/staff")
	seed := enginetest.Seed{Points: []inject.Point{{Method: "GET", URL: u, Location: inject.LocQuery, Name: "q", Value: "ann"}}}
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{}, seed, xmlinj.Check{})
	if len(enginetest.Find(rep, "inject.xpath")) != 1 {
		t.Error("the condition wasn't found")
	}
	for q, n := range sent {
		if n > 1 {
			t.Errorf("%q sent %d times", q, n)
		}
	}
	if len(sent) < 6 {
		t.Errorf("%d conditions sent, want three rounds of two", len(sent))
	}
}
