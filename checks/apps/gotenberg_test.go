package apps

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// gotenbergExpr is the Perl the check's injected argument runs.
var gotenbergExpr = regexp.MustCompile(`\$_=\\"yawast\\"\.\((\d+)\*(\d+)\)`)

// TestGotenberg: a metadata write whose value's newline runs the injected
// argument's Perl (the product in the returned PDF) is reported; one that
// refuses the value isn't, nor is a /health that isn't Gotenberg's.
func TestGotenberg(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name            string
		gotenberg, vuln bool
	}{{"8.30.1", true, true}, {"8.31.0", true, false}, {"other", false, true}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/health":
				if tt.gotenberg {
					fmt.Fprint(w, `{"status":"up","details":{"chromium":{"status":"up"},"libreoffice":{"status":"up"}}}`)
					return
				}
				fmt.Fprint(w, `{"status":"up"}`)
			case "/forms/pdfengines/metadata/write":
				r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
				if err := r.ParseMultipartForm(1 << 20); err != nil { //nolint:gosec // bounded by MaxBytesReader
					http.Error(w, "", http.StatusBadRequest)
					return
				}
				f, _, err := r.FormFile("files")
				if err != nil {
					http.Error(w, "", http.StatusBadRequest)
					return
				}
				pdf, _ := io.ReadAll(f)
				m := gotenbergExpr.FindStringSubmatch(r.FormValue("metadata"))
				if !tt.vuln || m == nil {
					http.Error(w, "At least one PDF engine cannot process the requested metadata", http.StatusBadRequest)
					return
				}
				a, _ := strconv.Atoi(m[1])
				b, _ := strconv.Atoi(m[2])
				w.Header().Set("Content-Type", "application/pdf")
				fmt.Fprintf(w, "%s<</Title (yawast%d)>>", pdf, a*b)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, Gotenberg{})
		srv.Close()
		want := tt.gotenberg && tt.vuln
		if got := len(enginetest.Find(rep, ruleGotenbergExiftool)) == 1; got != want {
			t.Errorf("%s: reported %v", tt.name, got)
		}
	}
}
