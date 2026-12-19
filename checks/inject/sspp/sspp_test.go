package sspp_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/inject/sspp"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
)

// app stands in for an Express app whose merge follows "__proto__": proto
// is its Object.prototype. With cors, answers name proto's exposedHeaders;
// with spaces, JSON is indented by proto's "json spaces". safe skips
// __proto__, as a fixed merge does.
func app(t *testing.T, cors, spaces, safe bool) (*httptest.Server, func() map[string]any) {
	var mu sync.Mutex
	proto := map[string]any{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var body map[string]any
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &body)
			if p, ok := body["__proto__"].(map[string]any); ok && !safe {
				mu.Lock()
				for k, v := range p {
					proto[k] = v
				}
				mu.Unlock()
			}
		}
		mu.Lock()
		defer mu.Unlock()
		if h, ok := proto["exposedHeaders"].([]any); ok && cors && len(h) > 0 {
			w.Header().Set("Access-Control-Expose-Headers", h[0].(string))
		}
		w.Header().Set("Content-Type", "application/json")
		doc := map[string]any{"status": "ok", "name": "lab"}
		var out []byte
		if n, ok := proto["json spaces"].(float64); ok && spaces && n > 0 {
			out, _ = json.MarshalIndent(doc, "", strings.Repeat(" ", int(n)))
		} else {
			out, _ = json.Marshal(doc)
		}
		_, _ = w.Write(out)
	}))
	t.Cleanup(srv.Close)
	return srv, func() map[string]any { mu.Lock(); defer mu.Unlock(); return proto }
}

func TestServerPrototypePollution(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name               string
		cors, spaces, safe bool
		want               string // what the finding says it saw
	}{
		{"cors", true, false, false, "Access-Control-Expose-Headers"},
		{"json spaces", false, true, false, "indented by seven spaces"},
		{"merge skips __proto__", true, true, true, ""},
		{"nothing shows it", false, false, false, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			srv, proto := app(t, c.cors, c.spaces, c.safe)
			u, _ := url.Parse(srv.URL + "/api/profile")
			p := inject.Point{Method: "POST", URL: u, Location: inject.LocJSON, Name: "name", Value: "lab",
				JSON: []byte(`{"name":"lab"}`), JSONPath: []any{"name"}}
			rep := enginetest.Run(t, srv.URL+"/", engine.Dangerous, recon.Root{}, enginetest.Seed{Points: []inject.Point{p}}, sspp.Check{})
			fs := enginetest.Find(rep, "inject.prototype-pollution.server")
			switch {
			case c.want == "" && len(fs) != 0:
				t.Fatalf("%+v", fs)
			case c.want != "" && (len(fs) != 1 || !strings.Contains(fs[0].Evidence.Data["how"], c.want)):
				t.Fatalf("%+v", fs)
			}
			// Put back either way: no header, no indentation.
			if pr := proto(); !c.safe && (pr["exposedHeaders"] != nil || pr["json spaces"] != 0.0) {
				t.Errorf("not put back: %v", pr)
			}
		})
	}
}

// setterApp stands in for an Express app with the cors middleware whose
// settings route sets a value at the path it's given: nested says a path
// of arrays ([["__proto__"], "x"]) gets past its check for "__proto__"
// (set-value 4.0.0, dset 3.1.3), plain that string paths do too (dot-prop
// 5.1.0). A value set on "exposedHeaders" through __proto__ is what the
// cors middleware names.
func setterApp(t *testing.T, plain, nested bool) *httptest.Server {
	var mu sync.Mutex
	exposed := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var body struct {
				Path  any
				Value any
			}
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &body)
			polluting := false
			switch p := body.Path.(type) {
			case string:
				polluting = plain && p == "__proto__.exposedHeaders"
			case []any:
				if first, ok := p[0].([]any); ok && len(first) == 1 && first[0] == "__proto__" {
					polluting = nested
				}
			}
			if polluting {
				mu.Lock()
				exposed, _ = body.Value.(string)
				mu.Unlock()
			}
		}
		mu.Lock()
		if exposed != "" {
			w.Header().Set("Access-Control-Expose-Headers", exposed)
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"theme":{"color":"light"}}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestSetterByPath: a settings route that sets a value at a path finds
// the pollution through a string path or a path of arrays, whichever the
// app follows; a setter that follows neither isn't reported.
func TestSetterByPath(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name          string
		plain, nested bool
		want          string
	}{
		{"string path", true, false, `"__proto__.exposedHeaders"`},
		{"path of arrays", false, true, `[["__proto__"],"exposedHeaders"]`},
		{"fixed", false, false, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			srv := setterApp(t, c.plain, c.nested)
			u, _ := url.Parse(srv.URL + "/api/settings")
			p := inject.Point{Method: "POST", URL: u, Location: inject.LocJSON, Name: "path", Value: "theme.color",
				JSON: []byte(`{"path":"theme.color","value":"dark"}`), JSONPath: []any{"path"}}
			rep := enginetest.Run(t, srv.URL+"/", engine.Dangerous, recon.Root{}, enginetest.Seed{Points: []inject.Point{p}}, sspp.Check{})
			fs := enginetest.Find(rep, "inject.prototype-pollution.server")
			if (c.want == "") != (len(fs) == 0) || (c.want != "" && !strings.Contains(fs[0].Evidence.Payload, c.want)) {
				t.Errorf("%+v", fs)
			}
		})
	}
}

// TestMultipartNested: a form whose parser follows the dots of field names
// (express-fileupload with parseNested; 1.1.8 skips "__proto__" but not
// "constructor.prototype") is reported through the second name.
func TestMultipartNested(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	exposed := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if err := r.ParseMultipartForm(1 << 20); err == nil { //nolint:gosec // a test server
				if v := r.MultipartForm.Value["constructor.prototype.exposedHeaders"]; len(v) > 0 {
					mu.Lock()
					exposed = v[0]
					mu.Unlock()
				}
			}
		}
		mu.Lock()
		if exposed != "" {
			w.Header().Set("Access-Control-Expose-Headers", exposed)
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","name":"lab"}`))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL + "/api/avatar")
	p := inject.Point{Method: "POST", URL: u, Location: inject.LocMultipart, Name: "caption", Value: "me",
		Body: url.Values{"caption": {"me"}}, Multipart: true, Files: []string{"avatar"}}
	rep := enginetest.Run(t, srv.URL+"/", engine.Dangerous, recon.Root{}, enginetest.Seed{Points: []inject.Point{p}}, sspp.Check{})
	fs := enginetest.Find(rep, "inject.prototype-pollution.server")
	if len(fs) != 1 || fs[0].Location.Parameter != "constructor.prototype.exposedHeaders" {
		t.Fatalf("%+v", fs)
	}
	mu.Lock()
	defer mu.Unlock()
	if exposed != "" {
		t.Errorf("not undone: %q", exposed)
	}
}

// exposingApp stands in for an Express app with the cors middleware:
// pollute says whether a request body reaches Object.prototype's
// exposedHeaders, and with what value.
func exposingApp(t *testing.T, pollute func(body []byte) (string, bool)) *httptest.Server {
	var mu sync.Mutex
	exposed := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			b, _ := io.ReadAll(r.Body)
			if v, ok := pollute(b); ok {
				mu.Lock()
				exposed = v
				mu.Unlock()
			}
		}
		mu.Lock()
		if exposed != "" {
			w.Header().Set("Access-Control-Expose-Headers", exposed)
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"theme":{"color":"light"}}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestDottedKeys: a body of dotted keys made nested (flat's unflatten
// before 5.0.1) reaches Object.prototype through "__proto__.exposedHeaders"
// as a key.
func TestDottedKeys(t *testing.T) {
	t.Parallel()
	srv := exposingApp(t, func(b []byte) (string, bool) {
		var body map[string]any
		_ = json.Unmarshal(b, &body)
		v, ok := body["__proto__.exposedHeaders"].(string)
		return v, ok
	})
	u, _ := url.Parse(srv.URL + "/api/preferences")
	p := inject.Point{Method: "POST", URL: u, Location: inject.LocJSON, Name: "theme.color", Value: "dark",
		JSON: []byte(`{"theme.color":"dark"}`), JSONPath: []any{"theme.color"}}
	rep := enginetest.Run(t, srv.URL+"/", engine.Dangerous, recon.Root{}, enginetest.Seed{Points: []inject.Point{p}}, sspp.Check{})
	fs := enginetest.Find(rep, "inject.prototype-pollution.server")
	if len(fs) != 1 || fs[0].Location.Parameter != "__proto__.exposedHeaders" {
		t.Fatalf("%+v", fs)
	}
}

// TestJSONPatch: a JSON Patch route refusing /__proto__/ but not
// /constructor/prototype/ (fast-json-patch before 3.1.1) is reported
// through the second; one refusing both isn't.
func TestJSONPatch(t *testing.T) {
	t.Parallel()
	for _, vuln := range []bool{true, false} {
		srv := exposingApp(t, func(b []byte) (string, bool) {
			var ops []map[string]any
			_ = json.Unmarshal(b, &ops)
			if len(ops) == 1 && ops[0]["path"] == "/constructor/prototype/exposedHeaders" && vuln {
				v, _ := ops[0]["value"].(string)
				return v, true
			}
			return "", false
		})
		u, _ := url.Parse(srv.URL + "/api/settings")
		p := inject.Point{Method: "PATCH", URL: u, Location: inject.LocJSON, Name: "value", Value: "dark",
			JSON: []byte(`[{"op":"replace","path":"/theme/color","value":"dark"}]`), JSONPath: []any{0, "value"}}
		rep := enginetest.Run(t, srv.URL+"/", engine.Dangerous, recon.Root{}, enginetest.Seed{Points: []inject.Point{p}}, sspp.Check{})
		if got := len(enginetest.Find(rep, "inject.prototype-pollution.server")) == 1; got != vuln {
			t.Errorf("vulnerable %v: found %v", vuln, got)
		}
	}
}
