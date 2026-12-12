package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/checks/web"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// rscTransportApp answers like a Next.js App Router app: its page's RSC
// payload carries two 4 KB typed arrays, the second written empty
// (vulnerable) or whole (fixed), then a row with the request's q.
func rscTransportApp(nextVersion string, misframed bool) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Vary", "rsc, next-router-state-tree")
		switch {
		case r.URL.Path == "/chunk.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprintf(w, `!function(){window.next={version:"%s",appDir:!0}}();`, nextVersion)
		case r.Header.Get("RSC") == "1" && r.URL.Path != "/report":
			w.Header().Set("Content-Type", "text/x-component")
			fmt.Fprint(w, "0:{\"b\":\"x\"}\n")
		case r.Header.Get("RSC") == "1":
			w.Header().Set("Content-Type", "text/x-component")
			fmt.Fprint(w, "0:{\"b\":\"x\"}\n14:o1000,"+strings.Repeat("A", 4096)+"15:o1000,")
			if !misframed {
				fmt.Fprint(w, strings.Repeat("A", 4096))
			}
			fmt.Fprintf(w, `8:["$","main",null,{"children":%q}]`+"\n", r.URL.Query().Get("q")) //nolint:gosec // a test app: the reflected value under test
		default:
			fmt.Fprint(w, `<html><head><script src="/chunk.js"></script></head><body><a href="/report?q=hi">r</a><script>self.__next_f.push([1,""])</script></body></html>`)
		}
	}))
}

func TestReactRSCTransport(t *testing.T) {
	for _, c := range []struct {
		name, version string
		misframed     bool
		want          string // "certain", "tentative", or ""
	}{
		{"misframed", "16.4.0", true, "certain"},
		{"affected version, nothing seen", "16.4.0", false, "tentative"},
		{"15.5 before the fix", "15.5.27", false, "tentative"},
		{"fixed", "16.4.1", false, ""},
		{"15.5 fixed", "15.5.28", false, ""},
	} {
		srv := rscTransportApp(c.version, c.misframed)
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5}, web.JSLibraries{}, ReactRSCTransport{})
		f := enginetest.Find(rep, ruleReactRSCTransport)
		got := ""
		if len(f) == 1 {
			got = f[0].Confidence.String()
			if c.misframed && f[0].Evidence.Data["request_input_misread"] != "true" {
				t.Errorf("%s: the marker wasn't found in the misread bytes: %v", c.name, f[0].Evidence.Data)
			}
		} else if len(f) > 1 {
			got = "several"
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q (%v)", c.name, got, c.want, enginetest.RuleIDs(rep))
		}
		srv.Close()
	}
}

func TestReactAffected(t *testing.T) {
	for v, want := range map[string]bool{
		"19.0.8": true, "19.0.9": false, "19.1.9": true, "19.1.10": false, "19.2.8": true, "19.2.9": false,
		"19.3.0": true, "19.3.1": false, "18.3.1": false, "19.3.0-canary-278794d7-20261002": false,
	} {
		if got := reactAffected(v); got != want {
			t.Errorf("reactAffected(%s) = %v", v, got)
		}
	}
}
