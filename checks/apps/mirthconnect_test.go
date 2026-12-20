package apps

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestMirthConnect: a Mirth Connect whose API parses commons-collections'
// transformer before the login check (401, where a missing class fails)
// is reported; one refusing the transformer too (4.4.1) isn't.
func TestMirthConnect(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Requested-With") != "OpenAPI" {
				http.Error(w, "csrf", http.StatusBadRequest)
				return
			}
			switch r.URL.Path {
			case "/api/server/version":
				fmt.Fprint(w, "4.4.0")
			case "/api/users":
				b, _ := io.ReadAll(r.Body)
				known := strings.HasPrefix(string(b), "<org.apache.commons.collections4.") && vulnerable
				if !known {
					http.Error(w, "Request failed.", http.StatusInternalServerError)
					return
				}
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, MirthConnect{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleMirthXStream)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
