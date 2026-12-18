package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// comfySite is ComfyUI; vulnerable serves the manager's config through
// /userdata/.
func comfySite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/system_stats":
			fmt.Fprint(w, `{"system":{"os":"linux","comfyui_version":"0.9.2"}}`)
		case r.RequestURI == "/userdata/ComfyUI-Manager%2Fconfig.ini" && vulnerable:
			fmt.Fprint(w, "[default]\npreview_method = none\nsecurity_level = normal\n")
		case r.URL.Path == "/":
			fmt.Fprint(w, "<html><title>ComfyUI</title></html>")
		default:
			http.NotFound(w, r)
		}
	})
}

func TestComfyUIManager(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(comfySite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, ComfyUIManager{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleComfyUIManager
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
