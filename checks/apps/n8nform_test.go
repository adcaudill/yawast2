package apps

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// n8nFormSite is an n8n form; vulnerable takes the JSON file entry and
// returns the file.
func n8nFormSite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var b struct {
				Files map[string]struct{ Filepath string } `json:"files"`
			}
			_ = json.NewDecoder(r.Body).Decode(&b)
			if vulnerable && b.Files["file1"].Filepath == "/etc/passwd" {
				fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\n")
			}
			return
		}
		fmt.Fprint(w, "<html><form class='n8n-form' id='n8n-form' novalidate></form></html>")
	})
}

func TestN8nForm(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(n8nFormSite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/form/docs", engine.Safe, recon.Root{}, N8nForm{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleN8nForm
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
