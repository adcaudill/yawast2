package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// rscApp answers like plugin-rsc's starter on the dev server: 0.5.5 imports
// a server function's id as given (node:path loads; its sep isn't callable,
// and the app renders), 0.5.6 refuses ids that aren't the app's.
func rscApp(vulnerable bool, calls *[]string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "_.rsc"):
			id := r.Header.Get("x-rsc-action")
			*calls = append(*calls, id)
			if vulnerable && strings.HasPrefix(id, "node:") {
				w.Header().Set("Content-Type", "text/x-component;charset=utf-8")
				w.WriteHeader(500)
				fmt.Fprint(w, `2d:{"name":"TypeError","message":"action.apply is not a function"}`)
				return
			}
			http.Error(w, "Internal Server Error", 500)
		case r.URL.Path == "/@vite/client":
			w.Header().Set("Content-Type", "text/javascript")
			fmt.Fprint(w, `console.debug("[vite] connecting..."); export const createHotContext = () => {};`)
		case r.URL.Path == "/":
			fmt.Fprint(w, `<html><body><h1>RSC</h1><script>import("/@id/__x00__virtual:vite-rsc/entry-browser")</script></body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestViteRSC(t *testing.T) {
	for _, vulnerable := range []bool{true, false} {
		var calls []string
		srv := rscApp(vulnerable, &calls)
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 3}, ViteRSC{})
		if f := enginetest.Find(rep, ruleViteRSC); vulnerable != (len(f) == 1) {
			t.Errorf("vulnerable %v: findings %v", vulnerable, enginetest.RuleIDs(rep))
		}
		for _, id := range calls {
			if strings.HasPrefix(id, "data:") || (id != "node:path#sep" && !strings.HasPrefix(id, "/yw")) {
				t.Errorf("unexpected server function id %q", id)
			}
		}
		srv.Close()
	}
}
