package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestH2O: Typeahead listing /etc/passwd is CVE-2024-5550; an import of
// /etc/passwd whose parse setup returns its lines is CVE-2023-6038, and
// the frame is deleted after. A release that denies the import reports
// only the lookup.
func TestH2O(t *testing.T) {
	t.Parallel()
	for _, imports := range []bool{true, false} {
		var deleted atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/3/Cloud":
				fmt.Fprint(w, `{"version":"3.40.0.4","cloud_name":"root"}`)
			case r.URL.Path == "/3/Typeahead/files" && r.URL.Query().Get("src") == "/etc/pass":
				fmt.Fprint(w, `{"src":"/etc/pass","matches":["/etc/passwd"]}`)
			case r.URL.Path == "/3/ImportFiles" && imports:
				fmt.Fprint(w, `{"files":["/etc/passwd"],"destination_frames":["nfs://etc/passwd"]}`)
			case r.URL.Path == "/3/ImportFiles":
				http.Error(w, `{"msg":"File /etc/passwd access denied"}`, http.StatusBadRequest)
			case r.URL.Path == "/3/ParseSetup" && r.Method == http.MethodPost:
				_ = r.ParseForm()
				if r.PostForm.Get("source_frames") == `["nfs://etc/passwd"]` {
					fmt.Fprint(w, `{"data":[["root:x:0:0:root:/root:/bin/bash"],["bin:x:1:1:bin:/bin:/sbin/nologin"]]}`)
					return
				}
				http.Error(w, "{}", http.StatusBadRequest)
			case r.Method == http.MethodDelete && r.URL.EscapedPath() == "/3/Frames/nfs:%2F%2Fetc%2Fpasswd":
				deleted.Store(true)
				fmt.Fprint(w, "{}")
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, H2O{})
		srv.Close()
		if len(enginetest.Find(rep, ruleH2OLookup)) != 1 {
			t.Errorf("imports %v: lookup not reported", imports)
		}
		if got := len(enginetest.Find(rep, ruleH2OImport)) == 1; got != imports {
			t.Errorf("imports %v: import reported %v", imports, got)
		}
		if imports && !deleted.Load() {
			t.Error("the imported frame wasn't deleted")
		}
	}
}

// TestH2ONotH2O: a /3/Cloud that isn't H2O's isn't probed.
func TestH2ONotH2O(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/3/Cloud" {
			fmt.Fprint(w, `{"status":"ok"}`)
			return
		}
		fmt.Fprint(w, `{"matches":["/etc/passwd"]}`)
	}))
	defer srv.Close()
	if rep := enginetest.Run(t, srv.URL+"/", engine.Safe, H2O{}); len(rep.Findings) != 0 {
		t.Errorf("findings on a site that isn't H2O: %v", rep.Findings)
	}
}
