package traversal_test

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/traversal"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

const passwd = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n" //nolint:gosec // a passwd file has no credentials

func TestTraversal(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<a href="/view?file=a.txt">a</a> <a href="/strip?file=a.txt">b</a> <a href="/safe?file=a.txt">c</a>
<a href="/doc?id=1">d</a>`)
	})
	// Joins the name to its directory, as filepath.Join would.
	mux.HandleFunc("/view", func(w http.ResponseWriter, r *http.Request) {
		if path.Join("/srv/files", r.URL.Query().Get("file")) == "/etc/passwd" {
			fmt.Fprint(w, passwd)
			return
		}
		fmt.Fprint(w, "file contents")
	})
	// Removes "../" once, which nested dots get through.
	mux.HandleFunc("/strip", func(w http.ResponseWriter, r *http.Request) {
		f := strings.ReplaceAll(r.URL.Query().Get("file"), "../", "")
		if path.Join("/srv/files", f) == "/etc/passwd" {
			fmt.Fprint(w, passwd)
			return
		}
		fmt.Fprint(w, "file contents")
	})
	// Keeps only the base name.
	mux.HandleFunc("/safe", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "contents of "+html.EscapeString(path.Base(r.URL.Query().Get("file"))))
	})
	// Always shows a passwd file (documentation): not a finding.
	mux.HandleFunc("/doc", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "<pre>"+passwd+"</pre>")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 20, MaxDepth: 2}, traversal.Check{})
	got := map[string]string{}
	for _, f := range rep.Findings {
		u, _, _ := strings.Cut(strings.TrimPrefix(f.Location.URL, srv.URL), "?")
		got[u] = f.Evidence.Data["technique"]
	}
	if got["/view"] != "relative" || got["/strip"] != "nested-dots" || len(got) != 2 {
		t.Errorf("findings: %v", got)
	}
}
