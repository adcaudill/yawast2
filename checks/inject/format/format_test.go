package format_test

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/inject/format"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
)

func TestFormatString(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		switch r.URL.Path {
		case "/printf": // fmt.Sprintf(name, 0xdeadbeef): the input is the format
			name = fmt.Sprintf(strings.ReplaceAll(name, "%n", ""), 0xdeadbeef) // the scenario: the input is the format
		case "/python": // "Hello " + name.format(user): a str.format field
			name = strings.ReplaceAll(name, "{0.__class__.__name__}", "User")
		case "/java":
			if strings.Contains(name, "%") {
				http.Error(w, "java.util.MissingFormatArgumentException: Format specifier '%08x'", http.StatusInternalServerError)
				return
			}
		}
		fmt.Fprintf(w, "<p>Hello %s</p>", html.EscapeString(name))
	}))
	defer srv.Close()
	for _, c := range []struct{ path, want string }{{"/printf", "printf"}, {"/python", "python-format"}, {"/java", "printf"}, {"/echo", ""}} {
		u, _ := url.Parse(srv.URL + c.path + "?name=ann")
		p := inject.Point{Method: "GET", URL: u, Name: "name", Value: "ann", Location: inject.LocQuery}
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, enginetest.Seed{Points: []inject.Point{p}}, format.Check{})
		fs := enginetest.Find(rep, "inject.format-string")
		got := ""
		if len(fs) == 1 {
			got = fs[0].Evidence.Data["technique"]
		}
		if len(fs) > 1 || got != c.want {
			t.Errorf("%s: %+v", c.path, fs)
		}
	}
}
