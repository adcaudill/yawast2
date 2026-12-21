package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var confluenceTestExpr = regexp.MustCompile(`setHeader\('([^']+)',\((\d+)\*(\d+)\)\)`)

// confluenceSite answers as Confluence at version; template evaluates
// text-inline.vm's expression (the label's \u escapes intact), setting the
// header it names.
func confluenceSite(version string, template bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if version == "7.4.9" && strings.HasSuffix(r.URL.EscapedPath(), "/_/;/WEB-INF/web.xml") {
			fmt.Fprint(w, `<web-app><display-name>Confluence</display-name></web-app>`)
			return
		}
		if template && r.URL.EscapedPath() == confluenceWebResource { // the affected releases have both
			fmt.Fprint(w, `<web-app><display-name>Confluence</display-name></web-app>`)
			return
		}
		switch r.URL.Path {
		case "/login.action":
			fmt.Fprintf(w, `<html><meta name="ajs-version-number" content="%s"><title>Log In - Confluence</title></html>`, version)
		case "/template/aui/text-inline.vm":
			_ = r.ParseForm()
			if template && strings.Contains(r.PostForm.Get("label"), "\\u0027") {
				if m := confluenceTestExpr.FindStringSubmatch(r.PostForm.Get("x")); m != nil {
					a, _ := strconv.Atoi(m[2])
					b, _ := strconv.Atoi(m[3])
					w.Header().Set(m[1], strconv.Itoa(a*b))
				}
			}
			fmt.Fprint(w, "<html></html>")
		default:
			http.NotFound(w, r)
		}
	})
}

func TestConfluence(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		version  string
		template bool
		want     string
	}{
		{"8.5.0", true, "[cve-2023-22515:firm cve-2023-22518:firm cve-2023-22527:certain cve-2026-21589:certain]"},
		{"8.5.3", true, "[cve-2023-22527:certain cve-2026-21589:certain]"},
		{"8.5.4", false, "[]"},
		{"7.13.6", false, "[cve-2022-26134:firm cve-2023-22518:firm]"},
		{"7.12.4", false, "[cve-2021-26084:firm cve-2022-26134:firm cve-2023-22518:firm]"},
		{"6.10.2", false, "[cve-2019-3396:firm cve-2021-26084:firm cve-2022-26134:firm cve-2023-22518:firm]"},
		{"7.19.16", false, "[]"},
		{"7.4.9", false, "[cve-2021-26084:firm cve-2021-26085:certain cve-2022-26134:firm cve-2023-22518:firm]"},
	} {
		srv := httptest.NewServer(confluenceSite(tt.version, tt.template))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, Confluence{})
		srv.Close()
		var got []string
		for _, f := range rep.Findings {
			got = append(got, strings.TrimPrefix(f.RuleID, "app.confluence.")+":"+f.Confidence.String())
		}
		slices.Sort(got)
		if fmt.Sprint(got) != tt.want {
			t.Errorf("%s template %v: %v, want %s", tt.version, tt.template, got, tt.want)
		}
	}
}
