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
	strutsCT     = regexp.MustCompile(`addHeader\('([^']+)','yawast-'\+\((\d+)\*(\d+)\)\)`)
	strutsNS     = regexp.MustCompile(`^/\$\{(\d+)\*(\d+)\}/(\w+)\.action$`)
	strutsEx     = regexp.MustCompile(`^%\{(\d+)\*(\d+)\}$`)
	strutsMethod = regexp.MustCompile(`^method:.*addHeader\(#parameters\.yh\[0\],#parameters\.yv\[0\]\+\((\d+)\*(\d+)\)\)`)
)

// strutsProduct is a*b for %{a*b}, or "".
func strutsProduct(v string) string {
	m := strutsEx.FindStringSubmatch(v)
	if m == nil {
		return ""
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	return strconv.Itoa(a * b)
}

// strutsSite is a Struts 2 app: OGNL in the Content-Type evaluated
// (s2045), and a namespace-less redirecting action whose namespace is
// evaluated (s2057) or kept as written (fixed).
func strutsSite(s2045, s2057 bool, more ...string) http.Handler {
	s2016, s2061, s2032 := false, false, false
	for _, m := range more {
		s2016 = s2016 || m == "s2016"
		s2061 = s2061 || m == "s2061"
		s2032 = s2032 || m == "s2032"
	}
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
		for k := range r.URL.Query() {
			if m := strutsMethod.FindStringSubmatch(k); s2032 && m != nil {
				a, _ := strconv.Atoi(m[1])
				b, _ := strconv.Atoi(m[2])
				w.Header().Set(r.URL.Query().Get("yh"), fmt.Sprintf("%s%d", r.URL.Query().Get("yv"), a*b))
			}
			if len(k) <= 9 || k[:9] != "redirect:" {
				continue
			}
			if p := strutsProduct(k[9:]); s2016 && p != "" {
				http.Redirect(w, r, "/"+p, http.StatusFound)
				return
			}
		}
		if v := r.URL.Query().Get("id"); v != "" {
			if p := strutsProduct(v); s2061 && p != "" {
				v = p
			}
			fmt.Fprintf(w, `<html><a id="%s">id</a></html>`, v)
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
		more         []string
	}{
		{true, false, "[" + ruleStrutsS2045 + "]", nil},
		{false, true, "[" + ruleStrutsS2057 + "]", nil},
		{false, false, "[]", nil},
		{false, false, "[" + ruleStrutsS2016 + "]", []string{"s2016"}},
		{false, false, "[" + ruleStrutsS2061 + "]", []string{"s2061"}},
		{false, false, "[" + ruleStrutsS2032 + "]", []string{"s2032"}},
	} {
		srv := httptest.NewServer(strutsSite(tt.s2045, tt.s2057, tt.more...))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 10}, Struts{})
		srv.Close()
		var got []string
		for _, f := range rep.Findings {
			got = append(got, f.RuleID)
		}
		sort.Strings(got)
		if fmt.Sprint(got) != tt.want {
			t.Errorf("S2-045 %v, S2-057 %v, %v: %v, want %s", tt.s2045, tt.s2057, tt.more, got, tt.want)
		}
	}
}
