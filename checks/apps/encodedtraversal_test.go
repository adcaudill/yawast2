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

// encodedSite serves passwd (or win.ini) for a ..%2f climb when vulnerable.
func encodedSite(vulnerable bool, file string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.RequestURI == "/":
			fmt.Fprint(w, "<html>app</html>")
		case vulnerable && strings.HasPrefix(r.RequestURI, "/..%2f") && strings.HasSuffix(r.RequestURI, file):
			if file == "etc/passwd" {
				fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\n")
			} else {
				fmt.Fprint(w, "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n")
			}
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	})
}

func TestEncodedTraversal(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		vulnerable bool
		file       string
	}{{true, "etc/passwd"}, {true, "windows/win.ini"}, {false, "etc/passwd"}} {
		srv := httptest.NewServer(encodedSite(tt.vulnerable, tt.file))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, EncodedTraversal{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleEncodedTraversal
		if got != tt.vulnerable {
			t.Errorf("%v %s: %v", tt.vulnerable, tt.file, rep.Findings)
		}
	}
}
