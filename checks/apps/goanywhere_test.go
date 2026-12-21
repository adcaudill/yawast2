package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestGoAnywhere: the title's version gates CVE-2025-10035 (fixed in 7.6.3
// on its line, 7.8.4 after) and CVE-2023-0669 (fixed in 7.1.2).
func TestGoAnywhere(t *testing.T) {
	t.Parallel()
	both := "[app.goanywhere.cve-2023-0669 app.goanywhere.cve-2025-10035]"
	license := "[app.goanywhere.cve-2025-10035]"
	for version, want := range map[string]string{
		"7.1.1": both, "7.1.2": license, "7.6.2": license, "7.6.3": "[]", "7.7.0": license,
		"7.8.0": license, "7.8.3": license, "7.8.4": "[]", "7.9.0": "[]",
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/goanywhere/auth/Login.xhtml" {
				fmt.Fprintf(w, "<html><head><title>GoAnywhere %s</title></head></html>", version)
				return
			}
			http.NotFound(w, r)
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, GoAnywhere{})
		srv.Close()
		var got []string
		for _, f := range rep.Findings {
			got = append(got, f.RuleID)
		}
		slices.Sort(got)
		if fmt.Sprint(got) != want {
			t.Errorf("%s: %v, want %s", version, got, want)
		}
	}
}
