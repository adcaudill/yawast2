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

// TestOllama: an /api/create that reads the path given (the errors tell an
// existing file from a missing one) is reported; one that ignores it isn't.
func TestOllama(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/":
				fmt.Fprint(w, "Ollama is running")
			case "/api/create":
				var body struct {
					Path string `json:"path"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				w.WriteHeader(http.StatusBadRequest)
				switch {
				case !vulnerable:
					fmt.Fprint(w, `{"error":"neither 'from' or 'files' was specified"}`)
				case body.Path == "/etc/passwd":
					fmt.Fprint(w, `{"error":"(line 1): command must be one of \"from\", \"license\""}`)
				default:
					fmt.Fprintf(w, `{"error":"error reading modelfile: open %s: no such file or directory"}`, body.Path)
				}
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, Ollama{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleOllamaFiles)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
