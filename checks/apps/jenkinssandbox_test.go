package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var jenkinsTestSleep = regexp.MustCompile(`YawastProbe\(\) \{ Thread\.sleep\((\d+)\) \}`)

// TestJenkinsSandbox: a checkScript that runs a checked class's constructor
// (its sleep delays the answer) by POST is CVE-2019-1003029, and also by GET
// CVE-2019-1003000; one that doesn't run it is not reported.
func TestJenkinsSandbox(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name      string
		post, get bool
		want      string
	}{
		{"1.48", true, true, "[app.jenkins.cve-2019-1003000 app.jenkins.cve-2019-1003029]"},
		{"1.53", true, false, "[app.jenkins.cve-2019-1003029]"},
		{"fixed", false, false, "[]"},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Jenkins", "2.138")
			if r.URL.Path != jenkinsCheckScriptPath {
				fmt.Fprint(w, "<html><title>Sign in [Jenkins]</title></html>")
				return
			}
			if r.Method == http.MethodGet && !c.get {
				http.Error(w, "method", http.StatusMethodNotAllowed)
				return
			}
			_ = r.ParseForm()
			if m := jenkinsTestSleep.FindStringSubmatch(r.Form.Get("value")); m != nil && (c.post || c.get) {
				ms, _ := strconv.Atoi(m[1])
				time.Sleep(time.Duration(ms) * time.Millisecond)
			}
			fmt.Fprint(w, "<div/>")
		}))
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{TimeDelay: time.Second}, JenkinsSandbox{})
		srv.Close()
		var got []string
		for _, f := range rep.Findings {
			got = append(got, f.RuleID)
		}
		if s := fmt.Sprint(slices.Sorted(slices.Values(got))); s != c.want {
			t.Errorf("%s: %s, want %s", c.name, s, c.want)
		}
	}
}
