package apps

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var langflowRaise = regexp.MustCompile(`raise Exception\('([^']+)'\+str\((\d+)\*(\d+)\)\)`)

// langflowSite is Langflow at version; vulnerable runs the decorator.
func langflowSite(version string, vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/version":
			fmt.Fprintf(w, `{"version":%q,"package":"Langflow"}`, version)
		case "/api/v1/validate/code":
			if !vulnerable {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `{"detail":"An API key must be passed as query or header"}`)
				return
			}
			b, _ := io.ReadAll(r.Body)
			var req struct{ Code string }
			_ = json.Unmarshal(b, &req)
			errs := []string{}
			if m := langflowRaise.FindStringSubmatch(req.Code); m != nil {
				a, _ := strconv.Atoi(m[2])
				c, _ := strconv.Atoi(m[3])
				errs = append(errs, fmt.Sprintf("%s%d", m[1], a*c))
			}
			out, _ := json.Marshal(map[string]any{"imports": map[string]any{"errors": []string{}}, "function": map[string]any{"errors": errs}})
			_, _ = w.Write(out)
		default:
			fmt.Fprint(w, "<html>Langflow</html>")
		}
	})
}

func TestLangflow(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		version    string
		vulnerable bool
		want       bool
	}{{"1.2.0", true, true}, {"1.2.0", false, false}, {"1.3.0", true, false}} {
		srv := httptest.NewServer(langflowSite(tt.version, tt.vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, Langflow{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleLangflowValidate
		if got != tt.want {
			t.Errorf("%+v: %v", tt, rep.Findings)
		}
	}
}
