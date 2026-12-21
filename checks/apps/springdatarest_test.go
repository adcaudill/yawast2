package apps

import (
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

var springPatchSleep = regexp.MustCompile(`"op":"test","path":"T\(java\.lang\.Thread\)\.sleep\((\d+)\)/[a-z]+"`)

// TestSpringDataREST: a record whose JSON Patch path runs as SpEL (the test
// operation's sleep delays the answer) is reported; a fixed one isn't. The
// check never sends an operation that writes.
func TestSpringDataREST(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		var base string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/":
				fmt.Fprintf(w, `{"_links":{"customers":{"href":"%s/customers{?page,size,sort}","templated":true},"profile":{"href":"%s/profile"}}}`, base, base)
			case r.URL.Path == "/customers":
				fmt.Fprintf(w, `{"_embedded":{"customers":[{"firstname":"Dave","lastname":"Matthews","_links":{"self":{"href":"%s/customers/1"}}}]}}`, base)
			case r.URL.Path == "/customers/1" && r.Method == http.MethodPatch:
				b, _ := io.ReadAll(r.Body)
				if m := springPatchSleep.FindSubmatch(b); m != nil && vulnerable {
					ms, _ := strconv.Atoi(string(m[1]))
					time.Sleep(time.Duration(ms) * time.Millisecond)
				}
				http.Error(w, `{"cause":null}`, http.StatusBadRequest)
			default:
				http.NotFound(w, r)
			}
		}))
		base = srv.URL
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{TimeDelay: time.Second}, SpringDataREST{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleSpringDataRESTPatch)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
