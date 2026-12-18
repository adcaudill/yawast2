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

// esPluginSite is Elasticsearch at version with a kopf site plugin;
// vulnerable lets ../ climb out of it.
func esPluginSite(version string, vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/":
			fmt.Fprintf(w, `{"version":{"number":%q},"tagline":"You Know, for Search"}`, version)
		case r.URL.Path == "/_nodes/plugins":
			fmt.Fprint(w, `{"nodes":{"a":{"plugins":[{"name":"kopf","site":true,"jvm":false}]}}}`)
		case vulnerable && strings.HasPrefix(r.RequestURI, "/_plugin/kopf/../") && strings.HasSuffix(r.RequestURI, "/etc/passwd"):
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\n")
		default:
			http.NotFound(w, r)
		}
	})
}

func TestElasticsearchPlugin(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		version    string
		vulnerable bool
		want       bool
	}{{"1.4.4", true, true}, {"1.4.4", false, false}, {"1.6.0", true, false}} {
		srv := httptest.NewServer(esPluginSite(tt.version, tt.vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, ElasticsearchPlugin{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleESPlugin
		if got != tt.want {
			t.Errorf("%+v: %v", tt, rep.Findings)
		}
	}
}
