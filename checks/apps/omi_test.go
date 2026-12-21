package apps

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestOMI: an OMI answering an enumeration without an Authorization header
// with its identity is reported, with its version; one closing the
// connection isn't.
func TestOMI(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			if !vulnerable || r.URL.Path != "/wsman" || r.Header.Get("Authorization") != "" {
				panic(http.ErrAbortHandler)
			}
			switch {
			case strings.Contains(string(b), "OMI_Identify"):
				_, _ = io.WriteString(w, "<SOAP-ENV:Envelope><p:ProductName>OMI</p:ProductName><p:ProductVersionString>1.6.8-0</p:ProductVersionString></SOAP-ENV:Envelope>")
			case strings.Contains(string(b), "Identify"):
				_, _ = io.WriteString(w, "<s:Envelope><wsmid:IdentifyResponse/></s:Envelope>")
			default:
				panic(http.ErrAbortHandler)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, OMI{})
		srv.Close()
		fs := enginetest.Find(rep, ruleOMIAuth)
		if got := len(fs) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
		if vulnerable && len(fs) == 1 && fs[0].Evidence.Data["version"] != "1.6.8-0" {
			t.Errorf("version %q", fs[0].Evidence.Data["version"])
		}
	}
}
