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
