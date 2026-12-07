package apps

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// fakeApache answers as Apache httpd: dots are the encodings of ".." it
// fails to catch (none when fixed); cgi says mod_cgi runs what /cgi-bin/
// reaches (a shell that evaluates "echo yw$((a+b))"), else /cgi-bin/ serves
// files.
func fakeApache(dots []string, cgi bool) http.Handler {
	sum := regexp.MustCompile(`echo yw\$\(\((\d+)\+(\d+)\)\)`)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.49 (Unix)")
		raw := r.RequestURI
		traversed := false
		for _, d := range dots {
			if strings.HasPrefix(raw, "/cgi-bin/"+d+"/") {
				traversed = true
			}
		}
		switch {
		case r.URL.Path == "/" && raw == "/":
			fmt.Fprint(w, "<html><body>It works!</body></html>")
		case !traversed:
			w.WriteHeader(http.StatusBadRequest)
		case cgi && strings.HasSuffix(raw, "/bin/sh") && r.Method == http.MethodPost:
			b, _ := io.ReadAll(r.Body)
			if m := sum.FindStringSubmatch(string(b)); m != nil {
				var a, c int
				_, _ = fmt.Sscan(m[1], &a)
				_, _ = fmt.Sscan(m[2], &c)
				fmt.Fprintf(w, "yw%d\n", a+c)
			}
		case cgi:
			w.WriteHeader(http.StatusInternalServerError) // it tried to run the file
		case strings.HasSuffix(raw, "/etc/passwd"):
			fmt.Fprint(w, passwd)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

const passwd = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n" //nolint:gosec // no credentials

func TestApacheTraversal(t *testing.T) {
	tests := []struct {
		name string
		h    http.Handler
		want string
	}{
		{"2.4.49", fakeApache([]string{".%2e"}, false), "CVE-2021-41773 file read"},
		{"2.4.49 with mod_cgi", fakeApache([]string{".%2e"}, true), "CVE-2021-41773 code execution"},
		// 2.4.50's "%%32%65" can't be simulated: Go's server refuses the
		// malformed escape before a handler sees it. test/labs/apache-traversal
		// has the real release.
		{"2.4.51", fakeApache(nil, true), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(tt.h)
			t.Cleanup(srv.Close)
			rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, ApacheTraversal{})
			got := ""
			for _, f := range rep.Findings {
				if f.RuleID == ruleApacheTraversal {
					got = f.Evidence.Data["cve"] + " " + f.Evidence.Data["impact"]
				}
			}
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}
