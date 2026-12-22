package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestVigorConnect: each page that gives a file from outside is reported,
// on Linux and on Windows; a fixed one, which answers its own page, isn't.
func TestVigorConnect(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, file, body string }{
		{"Linux", "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/:/bin/false\n"},
		{"Windows", "/windows/win.ini", "; for 16-bit app support\r\n[fonts]\r\n"},
		{"fixed", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				name := q.Get("show_file_name") + q.Get("filename")
				if c.file != "" && strings.HasPrefix(r.URL.Path, "/ACSServer/") && strings.HasSuffix(name, ".."+c.file) {
					fmt.Fprint(w, c.body)
					return
				}
				w.Header().Set("Content-Type", "text/html")
				fmt.Fprint(w, "<html><head><title>VigorConnect Central Management System</title></head></html>")
			}))
			defer srv.Close()
			rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, VigorConnect{})
			want := 1
			if c.file == "" {
				want = 0
			}
			for _, rule := range []string{ruleVigorConnectDownload, ruleVigorConnectWeb} {
				if got := len(enginetest.Find(rep, rule)); got != want {
					t.Errorf("%s: %d findings, want %d", rule, got, want)
				}
			}
		})
	}
}
