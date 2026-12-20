package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var gitListTestPager = regexp.MustCompile(`^--open-files-in-pager=sleep (\d+);$`)

// TestGitList: a search whose query becomes git grep's pager option (the
// sleep delays the answer, for a pattern that matches) is reported; one
// that ends the options first isn't.
func TestGitList(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/":
				fmt.Fprint(w, `<html><head><title>GitList</title></head><a href="/example/">example</a> <a href="/example/master/rss/">rss</a></html>`)
			case strings.HasPrefix(r.URL.Path, "/example/tree/") && strings.HasSuffix(r.URL.Path, "/search"):
				_ = r.ParseForm()
				pattern := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/example/tree/"), "/search")
				if m := gitListTestPager.FindStringSubmatch(r.PostForm.Get("query")); m != nil && vulnerable && pattern == "a" {
					secs, _ := strconv.Atoi(m[1])
					time.Sleep(time.Duration(secs) * time.Second)
				}
				fmt.Fprint(w, "<html>No results</html>")
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{TimeDelay: time.Second}, GitList{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleGitListPager)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
