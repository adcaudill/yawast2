package apps

import (
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// flinkSite is Flink's REST API at version; vulnerable serves passwd
// through the log handler.
func flinkSite(version string, vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/config":
			fmt.Fprintf(w, `{"refresh-interval":3000,"flink-version":%q}`, version)
		case vulnerable && r.RequestURI == flinkRead:
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\n")
		case r.URL.Path == "/":
			fmt.Fprint(w, "<html>Apache Flink Web Dashboard</html>")
		default:
			http.NotFound(w, r)
		}
	})
}

func TestFlink(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		version    string
		vulnerable bool
		want       bool
	}{{"1.11.2", true, true}, {"1.11.2", false, false}, {"1.11.3", true, false}} {
		srv := httptest.NewServer(flinkSite(tt.version, tt.vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, Flink{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleFlinkRead
		if got != tt.want {
			t.Errorf("%s vulnerable %v: %v", tt.version, tt.vulnerable, rep.Findings)
		}
	}
}

// TestFlinkUpload: at intrusive, an upload handler that writes the file
// where its name leads (and the log handler reads it back) is reported
// certain; one that refuses the name isn't reported.
func TestFlinkUpload(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		var mu sync.Mutex
		files := map[string]string{}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/config":
				fmt.Fprint(w, `{"flink-version":"1.11.2"}`)
			case r.URL.Path == "/jars/upload":
				_, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
				mr := multipart.NewReader(r.Body, params["boundary"])
				part, err := mr.NextPart()
				if err != nil || !vulnerable {
					w.WriteHeader(http.StatusBadRequest)
					fmt.Fprint(w, `{"errors":["Only Jar files are allowed."]}`)
					return
				}
				b, _ := io.ReadAll(part)
				name := part.FileName()
				mu.Lock()
				files["/tmp/"+name[strings.LastIndex(name, "/")+1:]] = string(b)
				mu.Unlock()
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `{"errors":["Exactly 1 file must be sent, received 0."]}`)
			case strings.HasPrefix(r.URL.Path, "/jobmanager/logs/"):
				raw := r.RequestURI
				i := strings.LastIndex(raw, "%252f")
				mu.Lock()
				body, ok := files["/tmp/"+raw[i+len("%252f"):]]
				mu.Unlock()
				if !ok {
					http.NotFound(w, r)
					return
				}
				fmt.Fprint(w, body)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, Flink{})
		srv.Close()
		fs := enginetest.Find(rep, ruleFlinkUpload)
		if got := len(fs) == 1 && fs[0].Confidence == finding.ConfidenceCertain; got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, fs)
		}
	}
}
