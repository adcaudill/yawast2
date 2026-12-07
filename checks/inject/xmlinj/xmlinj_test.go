package xmlinj_test

import (
	"net/http/httptest"
	"net/url"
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
