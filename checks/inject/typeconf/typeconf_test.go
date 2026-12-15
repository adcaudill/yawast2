package typeconf_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/adcaudill/yawast2/checks/inject/typeconf"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
)

func TestTypeConfusion(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		array := len(r.Form["q[]"]) > 0
		switch r.URL.Path {
		case "/php":
			if array {
				fmt.Fprint(w, "<b>Warning</b>: htmlspecialchars() expects parameter 1 to be string, array given in /var/www/search.php on line 12")
				return
			}
		case "/node":
			if array {
				http.Error(w, "TypeError: req.query.q.trim is not a function\n    at /app/routes/search.js:9:21", http.StatusInternalServerError)
				return
			}
		case "/broken": // fails either way: not about the type
			fmt.Fprint(w, "Array to string conversion")
			return
		}
		fmt.Fprint(w, "results")
	}))
	defer srv.Close()
	for _, c := range []struct {
		path, method, want string
	}{{"/php", "GET", "PHP"}, {"/node", "POST", "Node.js"}, {"/fine", "GET", ""}, {"/broken", "GET", ""}} {
		u, _ := url.Parse(srv.URL + c.path)
		p := inject.Point{Method: c.method, URL: u, Name: "q", Value: "shoes", Location: inject.LocForm, Body: url.Values{"q": {"shoes"}}}
		if c.method == "GET" {
			u.RawQuery = "q=shoes"
			p = inject.Point{Method: "GET", URL: u, Name: "q", Value: "shoes", Location: inject.LocQuery}
		}
		rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, enginetest.Seed{Points: []inject.Point{p}}, typeconf.Check{}) // POST forms need intrusive
		fs := enginetest.Find(rep, "inject.type-confusion")
		got := ""
		if len(fs) == 1 {
			got = fs[0].Evidence.Data["runtime"]
		}
		if len(fs) > 1 || got != c.want {
			t.Errorf("%s: %+v", c.path, fs)
		}
	}
}

// TestTypeConfusionJSON: a JSON field sent as an array reaches string
// code (Node.js); a field the API checks the type of is refused cleanly.
func TestTypeConfusionJSON(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			User struct {
				Name any `json:"name"`
			} `json:"user"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if _, ok := body.User.Name.([]any); ok {
			if r.URL.Path == "/checked" {
				http.Error(w, `{"error":"name must be a string"}`, http.StatusBadRequest)
				return
			}
			http.Error(w, "TypeError: body.user.name.toLowerCase is not a function\n    at /app/routes/users.js:14:30", http.StatusInternalServerError)
			return
		}
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer srv.Close()
	for _, c := range []struct{ path, want string }{{"/users", "Node.js"}, {"/checked", ""}} {
		u, _ := url.Parse(srv.URL + c.path)
		var points []inject.Point
		for _, p := range inject.FromRequest("POST", u, "application/json", `{"user":{"name":"bob"}}`, nil, "test") {
			if p.Location == inject.LocJSON {
				points = append(points, p)
			}
		}
		if len(points) != 1 {
			t.Fatalf("points %+v", points)
		}
		rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, enginetest.Seed{Points: points}, typeconf.Check{})
		fs := enginetest.Find(rep, "inject.type-confusion")
		got := ""
		if len(fs) == 1 {
			got = fs[0].Evidence.Data["runtime"]
		}
		if len(fs) > 1 || got != c.want {
			t.Errorf("%s: %+v", c.path, fs)
		}
	}
}
