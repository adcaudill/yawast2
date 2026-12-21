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

// paperCutSite answers as PaperCut with build; open serves the wizard's
// last page without a session, wizard shows the wizard (not set up).
func paperCutSite(build int, open, wizard bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/app" {
			http.NotFound(w, r)
			return
		}
		if wizard {
			fmt.Fprint(w, "<html><title>Configuration Wizard : Create account</title>PaperCut</html>")
			return
		}
		if r.URL.Query().Get("service") == "page/SetupCompleted" {
			if !open {
				http.Redirect(w, r, "/app?service=page/Home", http.StatusFound)
				return
			}
			fmt.Fprint(w, `<html><title>Configuration Wizard : Setup Complete</title><input type="submit" name="$Submit" value="Login"/></html>`)
			return
		}
		fmt.Fprintf(w, `<html><title>PaperCut Login</title><link href="/css/style.css?%dpapercut-mf"/></html>`, build)
	})
}

func TestPaperCut(t *testing.T) {
	t.Parallel()
	all := "[app.papercut.cve-2023-27350 app.papercut.cve-2023-27351 app.papercut.cve-2026-81578 app.papercut.cve-2026-82078]"
	for _, tt := range []struct {
		build        int
		open, wizard bool
		want         string
	}{
		{65190, true, false, all},
		{66714, false, false, "[app.papercut.cve-2026-81578 app.papercut.cve-2026-82078]"},
		{75000, false, false, "[]"}, // newer than 24.0: not told apart
		{65190, true, true, "[]"},   // not set up yet: the wizard is expected
	} {
		srv := httptest.NewServer(paperCutSite(tt.build, tt.open, tt.wizard))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, PaperCut{})
		srv.Close()
		var got []string
		for _, f := range rep.Findings {
			got = append(got, f.RuleID)
		}
		slices.Sort(got)
		if fmt.Sprint(got) != tt.want {
			t.Errorf("build %d open %v wizard %v: %v, want %s", tt.build, tt.open, tt.wizard, got, tt.want)
		}
	}
}
