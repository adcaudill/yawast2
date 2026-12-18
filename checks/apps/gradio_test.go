package apps

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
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
