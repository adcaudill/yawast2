package web_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/checks/web"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// optionsServer answers OPTIONS as Apache does, its Allow header leaking
// on the fourth request (leak; before it, 500s without Allow, as httpd
// answers when the leaked bytes aren't printable), only empty entries
// (empty), or never.
func optionsServer(mode string) *httptest.Server {
	var n atomic.Int32
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.27 (Unix)")
		if mode == "broken-2.4.29" {
			w.Header().Set("Server", "Apache/2.4.29 (Unix)")
		}
		if r.Method == http.MethodOptions {
			allow := "GET,HEAD,POST,OPTIONS"
			switch mode {
			case "leak":
				switch n.Add(1) {
				case 1, 2, 3:
					w.WriteHeader(http.StatusInternalServerError)
					return
				case 4:
					allow = `GET,HEAD,,HEAD,Cookie: session=s3cr3t;path=/,POST,OPTIONS`
				}
			case "empty":
				allow = "GET,HEAD,,POST,,OPTIONS"
			case "saturated", "broken-2.4.29":
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Header().Set("Allow", allow)
			return
		}
		fmt.Fprint(w, "<html><body>Hello</body></html>")
	}))
}

func TestOptionsbleed(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		mode string
		want finding.Confidence
		n    int
	}{
		{"leak", finding.ConfidenceCertain, 1},
		{"empty", finding.ConfidenceFirm, 1},
		{"saturated", finding.ConfidenceTentative, 1},
		// A server whose OPTIONS fails, on a fixed version: nothing.
		{"broken-2.4.29", 0, 0},
		{"fixed", 0, 0},
	} {
		t.Run(c.mode, func(t *testing.T) {
			t.Parallel()
			srv := optionsServer(c.mode)
			defer srv.Close()
			rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, web.Optionsbleed{})
			fs := enginetest.Find(rep, "http.apache.optionsbleed")
			if len(fs) != c.n {
				t.Fatalf("%+v", fs)
			}
			if c.n == 0 {
				return
			}
			if fs[0].Confidence != c.want {
				t.Errorf("confidence %s", fs[0].Confidence)
			}
			// The leaked bytes are not kept anywhere in the finding.
			ev := fmt.Sprintf("%+v %+v", fs[0].Evidence.Response, fs[0].Evidence.Data)
			if strings.Contains(ev, "s3cr3t") {
				t.Errorf("leaked memory kept: %s", ev)
			}
		})
	}
}
