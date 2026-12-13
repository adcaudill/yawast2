package code_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/inject/code"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
)

// TestOOBCodeInjection: code evaluated where nothing shows (no result, no
// error, no delay) is found by the lookup it makes, naming the language and
// the context; a page that only keeps the value isn't.
func TestOOBCodeInjection(t *testing.T) {
	oobSrv := oobtest.New()
	defer oobSrv.Close()
	// What each language's eval would look up: PHP only its own
	// gethostbyname (not inside Perl's scalar()), Python its own.
	php := regexp.MustCompile(`'\.\(fn\(\)=>gethostbyname\('([^']+)'\)\)\(\)\.'`)
	perlOnly := regexp.MustCompile(`scalar\(gethostbyname`)
	python := regexp.MustCompile(`^__import__\('socket'\)\.gethostbyname\('([^']+)'\)$`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("v")
		switch r.URL.Path {
		case "/php": // eval("return 'Hello " . $v . "';") in a background job
			if m := php.FindStringSubmatch(v); m != nil && !perlOnly.MatchString(v) {
				oobSrv.HitAll(m[1], "dns", "192.0.2.9")
			}
		case "/python": // eval(v) for a report sent later
			if m := python.FindStringSubmatch(v); m != nil {
				oobSrv.HitAll(m[1], "dns", "192.0.2.9")
			}
		}
		fmt.Fprint(w, "<p>Queued.</p>")
	}))
	defer srv.Close()
	pt := func(path, value string) inject.Point {
		u, _ := url.Parse(srv.URL + path)
		return inject.Point{Method: "GET", URL: u, Name: "v", Value: value, Location: inject.LocQuery}
	}
	seed := enginetest.Seed{Points: []inject.Point{pt("/php", "World"), pt("/python", "1+1"), pt("/kept", "World")}}
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe,
		engine.Settings{OOB: oobSrv.Session(t), OOBWait: 200 * time.Millisecond}, seed, code.Check{})
	var got []string
	for _, f := range enginetest.Find(rep, "inject.code") {
		u, _ := url.Parse(f.Location.URL)
		got = append(got, u.Path+" "+f.Evidence.Data["language"]+" "+f.Evidence.Data["context"]+" "+f.Evidence.Data["technique"])
	}
	sort.Strings(got)
	want := []string{"/php PHP single-quoted string out-of-band", "/python Python whole value out-of-band"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}
