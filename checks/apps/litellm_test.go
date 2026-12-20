package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var liteLLMTestSleep = regexp.MustCompile(`^Bearer yawast' \|\| \(SELECT pg_sleep\((\d+)\)\) \|\| '$`)

// TestLiteLLM: a proxy whose key lookup runs the key's pg_sleep (the 401
// delayed as asked) is reported; one that parameterizes it isn't, and a
// site that isn't LiteLLM isn't asked.
func TestLiteLLM(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name             string
		litellm, injects bool
		want             bool
	}{{"vulnerable", true, true, true}, {"fixed", true, false, false}, {"not litellm", false, true, false}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/openapi.json":
				if c.litellm {
					fmt.Fprint(w, `{"openapi":"3.1.0","info":{"title":"LiteLLM API"}}`)
					return
				}
				http.NotFound(w, r)
			case "/chat/completions":
				if !c.litellm {
					t.Errorf("%s: asked a site that isn't LiteLLM", c.name)
				}
				if m := liteLLMTestSleep.FindStringSubmatch(r.Header.Get("Authorization")); m != nil && c.injects {
					secs, _ := strconv.Atoi(m[1])
					time.Sleep(time.Duration(secs) * time.Second)
				}
				http.Error(w, `{"error":{"message":"Authentication Error"}}`, http.StatusUnauthorized)
			default:
				fmt.Fprint(w, "<html>LiteLLM</html>")
			}
		}))
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{TimeDelay: time.Second}, LiteLLM{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleLiteLLMKeySQLi)) == 1; got != c.want {
			t.Errorf("%s: reported %v", c.name, got)
		}
	}
}
