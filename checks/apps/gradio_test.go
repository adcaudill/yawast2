package apps

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// gradioSite is a Gradio app at version; component copies files into the
// cache, traversal lets /file= climb out of an upload's directory.
func gradioSite(version string, component, traversal bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uri := r.RequestURI
		switch {
		case r.URL.Path == "/config":
			fmt.Fprintf(w, `{"version":%q,"components":[{"id":3},{"id":4}]}`, version)
		case r.URL.Path == "/component_server" && component:
			var req struct {
				Fn   string `json:"fn_name"`
				Data string `json:"data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Fn == "move_resource_to_block_cache" && req.Data == "/etc/passwd" {
				fmt.Fprint(w, `"/tmp/gradio/abc/passwd"`)
				return
			}
			http.Error(w, `{"detail":"Function not found."}`, http.StatusNotFound)
		case r.URL.Path == "/upload":
			fmt.Fprint(w, `["/tmp/gradio/def/marker.txt"]`)
		case uri == "/file=/tmp/gradio/abc/passwd" && component,
			strings.HasPrefix(uri, "/file=/tmp/gradio/def/../") && strings.HasSuffix(uri, "/etc/passwd") && traversal:
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\n")
		case strings.HasPrefix(uri, "/file="):
			w.WriteHeader(http.StatusForbidden)
		default:
			fmt.Fprint(w, "<html>gradio</html>")
		}
	})
}

func TestGradioFiles(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		version              string
		component, traversal bool
		want                 string
	}{
		{"4.10.0", true, true, "[" + ruleGradioUpload + " " + ruleGradioComponent + "]"},
		{"4.12.0", true, false, "[" + ruleGradioComponent + "]"},
		{"4.13.0", true, true, "[]"}, // its version rules both out
	} {
		srv := httptest.NewServer(gradioSite(tt.version, tt.component, tt.traversal))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, GradioFiles{})
		srv.Close()
		var got []string
		for _, f := range rep.Findings {
			got = append(got, f.RuleID)
		}
		sort.Strings(got)
		if fmt.Sprint(got) != tt.want {
			t.Errorf("%s: %v, want %s", tt.version, got, tt.want)
		}
	}
}

// TestGradioFileData: an event whose file input takes /etc/passwd, and
// whose output names the copy in the cache, is CVE-2024-1728 (before
// 4.19.2); a release that fails the event isn't reported.
func TestGradioFileData(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		version string
		want    bool
	}{{"4.19.1", true}, {"4.19.2", false}} {
		var mu sync.Mutex
		joined := map[string]bool{}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/config":
				fmt.Fprintf(w, `{"version":%q,"components":[{"id":1,"type":"file"},{"id":2,"type":"uploadbutton"}],`+
					`"dependencies":[{"targets":[[2,"upload"]],"inputs":[2],"outputs":[1],"backend_fn":true}]}`, tt.version)
			case r.URL.Path == "/queue/join":
				var req struct {
					Data    []map[string]any `json:"data"`
					Session string           `json:"session_hash"`
					Fn      int              `json:"fn_index"`
					Trigger int              `json:"trigger_id"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				ok := len(req.Data) == 1 && req.Data[0]["path"] == "/etc/passwd" && req.Fn == 0 && req.Trigger == 2
				mu.Lock()
				joined[req.Session] = ok
				mu.Unlock()
				fmt.Fprint(w, `{"event_id":"e1"}`)
			case r.URL.Path == "/queue/data":
				mu.Lock()
				ok := joined[r.URL.Query().Get("session_hash")]
				mu.Unlock()
				fmt.Fprint(w, "data: {\"msg\": \"estimation\"}\n\n")
				if ok && tt.want {
					fmt.Fprint(w, `data: {"msg": "process_completed", "output": {"data": [{"path": "/tmp/gradio/f00/passwd"}]}, "success": true}`+"\n\n")
					return
				}
				fmt.Fprint(w, `data: {"msg": "process_completed", "output": {"error": null}, "success": false}`+"\n\n")
			case r.RequestURI == "/file=/tmp/gradio/f00/passwd":
				fmt.Fprint(w, testPasswd)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, GradioFiles{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleGradioFileData)) == 1; got != tt.want {
			t.Errorf("%s: reported %v", tt.version, got)
		}
	}
}
