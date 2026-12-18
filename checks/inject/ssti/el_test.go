package ssti_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"testing"

	"github.com/adcaudill/yawast2/checks/inject/ssti"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
)

var (
	product = regexp.MustCompile(`^(\d+)\*(\d+)$`)
	concat  = regexp.MustCompile(`^'([a-z]+)'\+'([a-z]+)'$`)
)

// elApp simulates a SpEL-style engine evaluating the whole value: /show
// shows the result, /errors shows only parse errors, /plain shows the input.
func elApp() *httptest.Server {
	eval := func(q string) (string, error) {
		if m := product.FindStringSubmatch(q); m != nil {
			a, _ := strconv.Atoi(m[1])
			b, _ := strconv.Atoi(m[2])
			return strconv.Itoa(a * b), nil
		}
		if m := concat.FindStringSubmatch(q); m != nil {
			return m[1] + m[2], nil
		}
		if regexp.MustCompile(`'`).MatchString(q) {
			return "", fmt.Errorf("org.springframework.expression.spel.SpelParseException: EL1046E: Cannot find terminating ' for string")
		}
		return q, nil
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/show", func(w http.ResponseWriter, r *http.Request) {
		v, err := eval(r.URL.Query().Get("q"))
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		fmt.Fprint(w, "<p>Result: "+v+"</p>")
	})
	mux.HandleFunc("/errors", func(w http.ResponseWriter, r *http.Request) {
		if _, err := eval(r.URL.Query().Get("q")); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		fmt.Fprint(w, "<p>Saved.</p>")
	})
	mux.HandleFunc("/plain", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<p>You said: "+url.QueryEscape(r.URL.Query().Get("q"))+"</p>")
	})
	// A Java application's session cookie, as the root shows it.
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "JSESSIONID=8E0A0C1D2B3C4D5E6F708192A3B4C5D6; Path=/; HttpOnly")
		mux.ServeHTTP(w, r)
	}))
}

func TestExpressionLanguage(t *testing.T) {
	srv := elApp()
	defer srv.Close()
	var pts []inject.Point
	for _, path := range []string{"/show", "/errors", "/plain"} {
		u, _ := url.Parse(srv.URL + path + "?q=7")
		pts = append(pts, inject.Point{Method: "GET", URL: u, Location: inject.LocQuery, Name: "q", Value: "7"})
	}
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, enginetest.Seed{Points: pts}, ssti.Check{})
	got := map[string]string{}
	for _, f := range rep.Findings {
		u, _ := url.Parse(f.Location.URL)
		got[u.Path] = f.RuleID + " " + f.Evidence.Data["technique"]
	}
	want := map[string]string{"/show": "inject.el evaluation", "/errors": "inject.el error"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q, want %q", k, got[k], v)
		}
	}
	if _, ok := got["/plain"]; ok {
		t.Errorf("false positive: /plain %s", got["/plain"])
	}
}

// TestCalculatorIsNotEL: a calculator multiplies, but it isn't an
// expression language: it can't call String.concat.
func TestCalculatorIsNotEL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "JSESSIONID=8E0A0C1D2B3C4D5E6F708192A3B4C5D6; Path=/")
		if m := product.FindStringSubmatch(r.URL.Query().Get("expr")); m != nil {
			a, _ := strconv.Atoi(m[1])
			b, _ := strconv.Atoi(m[2])
			fmt.Fprintf(w, "<p>%d</p>", a*b)
			return
		}
		fmt.Fprint(w, `<p>invalid expression</p><a href="/calc?expr=6*7">calc</a>`)
	}))
	defer srv.Close()
	pts := []inject.Point{{Method: "GET", URL: mustURL(t, srv.URL+"/calc?expr=6*7"), Name: "expr", Value: "6*7", Location: inject.LocQuery}}
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, enginetest.Seed{Points: pts}, ssti.Check{})
	for _, f := range rep.Findings {
		t.Errorf("a calculator reported: %s %v", f.RuleID, f.Evidence.Data)
	}
}

// TestELStrutsForms: OGNL evaluated inside a quoted string (S2-007's
// conversion error: ' + (a*b) + ') and a value evaluated into a redirect's
// Location (S2-012's redirect result) are found; the same pages quoting
// the value safely aren't.
func TestELStrutsForms(t *testing.T) {
	quoted := regexp.MustCompile(`^' \+ \((\d+)\*(\d+)\) \+ '$`)
	quotedConcat := regexp.MustCompile(`^' \+ \('([a-z]+)'\+'([a-z]+)'\) \+ '$`)
	percent := regexp.MustCompile(`%\{(\d+)\*(\d+)\}`) // appended to the value
	percentConcat := regexp.MustCompile(`%\{'([a-z]+)'\+'([a-z]+)'\}`)
	eval := func(v string, prod, cat *regexp.Regexp) (string, bool) {
		if m := prod.FindStringSubmatch(v); m != nil {
			a, _ := strconv.Atoi(m[1])
			b, _ := strconv.Atoi(m[2])
			return strconv.Itoa(a * b), true
		}
		if m := cat.FindStringSubmatch(v); m != nil {
			return m[1] + m[2], true
		}
		return "", false
	}
	for _, vulnerable := range []bool{true, false} {
		mux := http.NewServeMux()
		mux.HandleFunc("/age", func(w http.ResponseWriter, r *http.Request) {
			v := r.URL.Query().Get("age")
			if out, ok := eval(v, quoted, quotedConcat); ok && vulnerable {
				v = out
			}
			fmt.Fprintf(w, `<input name="age" value="%s">`, url.QueryEscape(v))
		})
		mux.HandleFunc("/name", func(w http.ResponseWriter, r *http.Request) {
			v := r.URL.Query().Get("name")
			if out, ok := eval(v, percent, percentConcat); ok && vulnerable {
				v = out
			}
			http.Redirect(w, r, "/index.jsp?name="+url.QueryEscape(v), http.StatusFound)
		})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Add("Set-Cookie", "JSESSIONID=8E0A0C1D2B3C4D5E6F708192A3B4C5D6; Path=/; HttpOnly") // Java
			mux.ServeHTTP(w, r)
		}))
		var pts []inject.Point
		for _, p := range []string{"age", "name"} {
			u, _ := url.Parse(srv.URL + "/" + p + "?" + p + "=1")
			pts = append(pts, inject.Point{Method: "GET", URL: u, Location: inject.LocQuery, Name: p, Value: "1"})
		}
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, enginetest.Seed{Points: pts}, ssti.Check{})
		srv.Close()
		got := map[string]bool{}
		for _, f := range rep.Findings {
			got[f.Location.Parameter] = true
		}
		if got["age"] != vulnerable || got["name"] != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, got)
		}
	}
}
