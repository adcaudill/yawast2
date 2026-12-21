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
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// unomiSleep is the delay a vulnerable Unomi's script asks for.
var unomiSleep = regexp.MustCompile(`script::Thread\.sleep\((\d+)\)`)

// TestUnomi: a /context.json that runs a condition's script:: parameter
// (the answer delayed as asked) is reported; one that ignores it isn't.
func TestUnomi(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/context.json" || r.Method != http.MethodPost {
				http.NotFound(w, r)
				return
			}
			body, _ := io.ReadAll(r.Body)
			var req struct {
				SessionID string `json:"sessionId"`
			}
			_ = json.Unmarshal(body, &req)
			if m := unomiSleep.FindSubmatch(body); m != nil && vulnerable {
				ms, _ := strconv.Atoi(string(m[1]))
				time.Sleep(time.Duration(ms) * time.Millisecond)
			}
			fmt.Fprintf(w, `{"profileId":"p-1","sessionId":%q,"profileProperties":null}`, req.SessionID)
		}))
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{TimeDelay: time.Second}, Unomi{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleUnomi)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
