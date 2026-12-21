package apps

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var couchFirstRoles = regexp.MustCompile(`"roles":\[([^\]]*)\]`)

// TestCouchDB: a CouchDB that stores a sign-up's first roles key (the
// session holds the role) is reported, and the user is deleted; one that
// takes the last isn't reported.
func TestCouchDB(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		var mu sync.Mutex
		roles := map[string][]string{}
		deleted := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/":
				fmt.Fprint(w, `{"couchdb":"Welcome","version":"2.1.0"}`)
			case strings.HasPrefix(r.URL.Path, "/_users/org.couchdb.user:") && r.Method == http.MethodPut:
				b, _ := io.ReadAll(r.Body)
				all := couchFirstRoles.FindAllSubmatch(b, -1)
				pick := all[len(all)-1][1]
				if vulnerable {
					pick = all[0][1]
				}
				var rs []string
				_ = json.Unmarshal([]byte("["+string(pick)+"]"), &rs)
				mu.Lock()
				roles[strings.TrimPrefix(r.URL.Path, "/_users/org.couchdb.user:")] = rs
				mu.Unlock()
				w.WriteHeader(http.StatusCreated)
				fmt.Fprint(w, `{"ok":true}`)
			case r.URL.Path == "/_session":
				user, _, _ := r.BasicAuth()
				mu.Lock()
				b, _ := json.Marshal(map[string]any{"ok": true, "userCtx": map[string]any{"name": user, "roles": roles[user]}})
				mu.Unlock()
				_, _ = w.Write(b)
			case strings.HasPrefix(r.URL.Path, "/_users/") && r.Method == http.MethodGet:
				fmt.Fprint(w, `{"_rev":"1-abc"}`)
			case strings.HasPrefix(r.URL.Path, "/_users/") && r.Method == http.MethodDelete && r.URL.Query().Get("rev") == "1-abc":
				mu.Lock()
				deleted = true
				mu.Unlock()
				fmt.Fprint(w, `{"ok":true}`)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, CouchDB{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleCouchDBRoles)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
		mu.Lock()
		if !deleted {
			t.Errorf("vulnerable %v: the user wasn't deleted", vulnerable)
		}
		mu.Unlock()
	}
}
