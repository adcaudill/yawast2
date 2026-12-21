package apps

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestNexusJEXL: a preview, without credentials, that follows the
// expression's truth (assets for != null, none for == null) is reported; a
// preview that wants a permission isn't, and an empty Nexus is only noted.
func TestNexusJEXL(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name               string
		vulnerable, assets bool
	}{{"3.14.0", true, true}, {"3.15.0", false, true}, {"no assets", true, false}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/service/extdirect" {
				http.NotFound(w, r)
				return
			}
			var req struct {
				Data []struct {
					Filter []map[string]string `json:"filter"`
				} `json:"data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if !tt.vulnerable {
				fmt.Fprint(w, `{"tid":8,"result":{"message":"User is not permitted: nexus:selectors:*","success":false}}`)
				return
			}
			total := 0
			for _, f := range req.Data[0].Filter {
				if f["property"] == "expression" && f["value"] == nexusJEXLTrue && tt.assets {
					total = 9
				}
			}
			fmt.Fprintf(w, `{"tid":8,"result":{"total":%d,"success":true,"data":[]}}`, total)
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, NexusJEXL{})
		srv.Close()
		want := tt.vulnerable && tt.assets
		if got := len(enginetest.Find(rep, ruleNexusJEXL)) == 1; got != want {
			t.Errorf("%s: reported %v", tt.name, got)
		}
	}
}
