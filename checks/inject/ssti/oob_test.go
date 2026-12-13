package ssti_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/inject/ssti"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
)

// TestOOBTemplateInjection: a template rendered where its output never
// shows (an email) is found by the lookup its expression makes, naming the
// engine; a value the page only keeps isn't.
func TestOOBTemplateInjection(t *testing.T) {
	oobSrv := oobtest.New()
	defer oobSrv.Close()
	jinja := regexp.MustCompile(`\{\{lipsum\.__globals__\.__builtins__\.__import__\('socket'\)\.gethostbyname\('([^']+)'\)\}\}`)
	twig := regexp.MustCompile(`\{\{\['http://([^/']+)/'\]\|map\('file_get_contents'\)\|join\}\}`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("name")
		re := map[string]*regexp.Regexp{"/welcome-email": jinja, "/invoice": twig}[r.URL.Path]
		if re != nil {
			if m := re.FindStringSubmatch(v); m != nil {
				oobSrv.HitAll(m[1], "dns", "192.0.2.9")
			}
		}
		fmt.Fprint(w, "<p>Thanks, we'll email you.</p>")
	}))
	defer srv.Close()
	pt := func(path string) inject.Point {
		u, _ := url.Parse(srv.URL + path)
		return inject.Point{Method: "GET", URL: u, Name: "name", Value: "Alice", Location: inject.LocQuery}
	}
	seed := enginetest.Seed{Points: []inject.Point{pt("/welcome-email"), pt("/invoice"), pt("/kept")}}
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe,
		engine.Settings{OOB: oobSrv.Session(t), OOBWait: 200 * time.Millisecond}, seed, ssti.Check{})
	var got []string
	for _, f := range enginetest.Find(rep, "inject.ssti") {
		u, _ := url.Parse(f.Location.URL)
		got = append(got, u.Path+" "+f.Evidence.Data["engines"])
	}
	sort.Strings(got)
	want := []string{"/invoice Twig", "/welcome-email Jinja2"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}
