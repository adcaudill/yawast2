package apps

import (
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// springServer answers like the lab's servers (test/labs/spring4shell):
// "vulnerable" (WAR on Tomcat 9.0.60), "spring-fixed", "tomcat-fixed"
// (the class loader binds; deeper paths are a 500), "boot-jar" (the class
// loader binds; Tomcat's context isn't there), and "strict" (any unknown
// parameter is a 400).
func springServer(mode string, posts *atomic.Int32) http.Handler {
	const loader = "class.module.classLoader."
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Add("Set-Cookie", "JSESSIONID=8E0A0C1D2B3C4D5E6F708192A3B4C5D6; Path=/; HttpOnly") // Java's session
			fmt.Fprint(w, `<a href="/greeting?name=friend">g</a><form method="post" action="/order"><input name="qty" value="1"></form>`)
			return
		}
		if r.URL.Path == "/order" {
			posts.Add(1)
		}
		_ = r.ParseForm()
		for k, vs := range r.Form {
			bad := vs[0] == "yawast"
			switch {
			case k == "name" || k == "qty":
			case mode == "strict":
				w.WriteHeader(http.StatusBadRequest)
				return
			case mode == "spring-fixed" || !strings.HasPrefix(k, loader):
			case strings.TrimPrefix(k, loader) == "DefaultAssertionStatus":
				if bad {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
			case strings.HasPrefix(k, loader+"resources.context"):
				switch mode {
				case "tomcat-fixed":
					w.WriteHeader(http.StatusInternalServerError)
					return
				case "vulnerable":
					if bad && (strings.HasSuffix(k, ".rotatable") || strings.HasSuffix(k, ".reloadable")) {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
				}
			}
		}
		fmt.Fprint(w, "Hello")
	})
}

func TestSpring4Shell(t *testing.T) {
	for _, c := range []struct {
		mode string
		want bool
		note bool
	}{
		{"vulnerable", true, false},
		{"spring-fixed", false, false},
		{"tomcat-fixed", false, true},
		{"boot-jar", false, true},
		{"strict", false, false},
	} {
		t.Run(c.mode, func(t *testing.T) {
			var posts atomic.Int32
			rep := run(t, springServer(c.mode, &posts), Spring4Shell{})
			got := false
			for _, f := range rep.Findings {
				if f.RuleID == ruleSpring4Shell {
					got = true
					if f.Location.Parameter != "class.module.classLoader" || len(f.Evidence.Related) != 3 ||
						!strings.HasSuffix(strings.Split(f.Location.URL, "?")[0], "/greeting") {
						t.Errorf("finding: %+v", f)
					}
				}
			}
			if got != c.want {
				t.Errorf("finding = %v, want %v (%v)", got, c.want, enginetest.RuleIDs(rep))
			}
			noted := false
			for _, ch := range rep.Checks {
				for _, n := range ch.Notes {
					noted = noted || strings.Contains(n, "access log valve")
				}
			}
			if noted != c.note {
				t.Errorf("note = %v, want %v", noted, c.note)
			}
			if posts.Load() != 0 {
				t.Errorf("a POST form was probed at the default level (%d requests)", posts.Load())
			}
		})
	}
}
