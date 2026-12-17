package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strconv"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var (
	strutsCT = regexp.MustCompile(`addHeader\('([^']+)','yawast-'\+\((\d+)\*(\d+)\)\)`)
	strutsNS = regexp.MustCompile(`^/\$\{(\d+)\*(\d+)\}/(\w+)\.action$`)
)

// strutsSite is a Struts 2 app: OGNL in the Content-Type evaluated
// (s2045), and a namespace-less redirecting action whose namespace is
// evaluated (s2057) or kept as written (fixed).
func strutsSite(s2045, s2057 bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "JSESSIONID=abc; Path=/; HttpOnly")
		if m := strutsCT.FindStringSubmatch(r.Header.Get("Content-Type")); m != nil && s2045 {
			a, _ := strconv.Atoi(m[2])
			b, _ := strconv.Atoi(m[3])
			w.Header().Set(m[1], fmt.Sprintf("yawast-%d", a*b))
		}
		if m := strutsNS.FindStringSubmatch(r.URL.Path); m != nil {
			ns := "${" + m[1] + "*" + m[2] + "}"
			if s2057 {
				a, _ := strconv.Atoi(m[1])
				b, _ := strconv.Atoi(m[2])
				ns = strconv.Itoa(a * b)
			}
			http.Redirect(w, r, "/"+ns+"/register2.action", http.StatusFound)
			return
		}
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<html><a href="/actionChain1.action">chain</a></html>`)
		case "/actionChain1.action":
			http.Redirect(w, r, "/register2.action", http.StatusFound)
		default:
			fmt.Fprint(w, "<html>ok</html>")
		}
	})
}

func TestStruts(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		s2045, s2057 bool
		want         string
	}{
		{true, false, "[" + ruleStrutsS2045 + "]"},
		{false, true, "[" + ruleStrutsS2057 + "]"},
		{false, false, "[]"},
	} {
		srv := httptest.NewServer(strutsSite(tt.s2045, tt.s2057))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 10}, Struts{})
		srv.Close()
		var got []string
		for _, f := range rep.Findings {
			got = append(got, f.RuleID)
		}
		sort.Strings(got)
		if fmt.Sprint(got) != tt.want {
			t.Errorf("S2-045 %v, S2-057 %v: %v, want %s", tt.s2045, tt.s2057, got, tt.want)
		}
	}
}
