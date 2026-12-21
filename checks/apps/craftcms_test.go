package apps

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestCraftCMS: a conditions/render that builds the FnStream behavior
// (phpcredits printed) is reported; one that refuses the config isn't.
func TestCraftCMS(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Powered-By", "Craft CMS")
			if r.Method != http.MethodPost {
				fmt.Fprint(w, "<html><body>Lab</body></html>")
				return
			}
			_ = r.ParseForm()
			if !vulnerable {
				http.Error(w, "Bad Request", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			if strings.Contains(r.PostForm.Get("config"), "phpcredits") {
				fmt.Fprint(w, "<h1>PHP Credits</h1>")
			}
			fmt.Fprint(w, "<title>Internal Server Error</title>")
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, CraftCMS{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleCraftConditions)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}

// craftSite is a Craft whose image transform builds behaviors (transform)
// and that reads its options from the query string (argv).
func craftSite(transform, argv bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "Craft CMS")
		switch {
		case r.URL.Query().Get("p") == "admin/login":
			http.SetCookie(w, &http.Cookie{Name: "CRAFT_CSRF_TOKEN", Value: "c1"}) //nolint:gosec // a test server's cookie
			fmt.Fprint(w, `<script>window.Craft = {"csrfTokenValue":"tok1"};</script>`)
		case r.URL.Query().Get("p") == "admin/actions/assets/generate-transform":
			body, _ := io.ReadAll(r.Body)
			if r.Header.Get("X-CSRF-Token") != "tok1" || !strings.Contains(r.Header.Get("Cookie"), "CRAFT_CSRF_TOKEN=c1") {
				http.Error(w, "", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			if transform && strings.Contains(string(body), "phpcredits") {
				fmt.Fprint(w, "<h1>PHP Credits</h1>")
			}
			fmt.Fprint(w, `{"message":"Image transform cannot be created."}`)
		case r.Method == http.MethodPost:
			http.Error(w, "Bad Request", http.StatusBadRequest)
		case argv && strings.HasPrefix(r.URL.Query().Get("--templatesPath"), "/proc/yawast-"):
			http.NotFound(w, r)
		default:
			fmt.Fprint(w, "<html><body>Lab</body></html>")
		}
	})
}

// TestCraftCMSTransformArgv: the image transform calling phpcredits is
// CVE-2025-32432; the home page not found with ?--templatesPath= (and
// found with a single dash) is CVE-2024-56145.
func TestCraftCMSTransformArgv(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ transform, argv bool }{{true, true}, {true, false}, {false, false}} {
		srv := httptest.NewServer(craftSite(tt.transform, tt.argv))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, CraftCMS{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleCraftTransform)) == 1; got != tt.transform {
			t.Errorf("%+v: transform reported %v", tt, got)
		}
		if got := len(enginetest.Find(rep, ruleCraftArgv)) == 1; got != tt.argv {
			t.Errorf("%+v: argv reported %v", tt, got)
		}
		if len(enginetest.Find(rep, ruleCraftConditions)) != 0 {
			t.Errorf("%+v: conditions reported", tt)
		}
	}
}
