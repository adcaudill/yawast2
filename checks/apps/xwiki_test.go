package apps

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var xwikiPrint = regexp.MustCompile(`println\("(\w+)" \+ "(\w+)" \+ \((\d+)\*(\d+)\)\)`)

// xwikiSite is XWiki under /xwiki/ (its root redirecting there); the pages
// in run run the Groovy in their search text.
func xwikiSite(run map[string]bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/":
			http.Redirect(w, r, "/xwiki/bin/view/Main/", http.StatusFound)
		case strings.HasPrefix(r.URL.Path, "/xwiki/bin/get/"):
			text := r.URL.Query().Get("text")
			out := html.EscapeString(text)
			if m := xwikiPrint.FindStringSubmatch(text); m != nil && run[strings.TrimPrefix(r.URL.Path, "/xwiki/bin/get/")] {
				var a, b int64
				_, _ = fmt.Sscan(m[3], &a)
				_, _ = fmt.Sscan(m[4], &b)
				out = fmt.Sprintf("%s%s%d", m[1], m[2], a*b)
			}
			fmt.Fprintf(w, "<rss><channel><title>Search: %s</title></channel></rss>", out)
		default:
			fmt.Fprint(w, `<html data-xwiki-reference="xwiki:Main.WebHome" data-xwiki-rest-url="/xwiki/rest/wikis/xwiki/spaces/Main/pages/WebHome"></html>`)
		}
	})
}

func TestXWikiGroovy(t *testing.T) {
	t.Parallel()
	for _, run := range []map[string]bool{
		{"Main/SolrSearch": true, "Main/DatabaseSearch": true}, {"Main/SolrSearch": true}, {},
	} {
		srv := httptest.NewServer(xwikiSite(run))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, XWikiGroovy{})
		srv.Close()
		got := map[string]bool{}
		for _, f := range rep.Findings {
			got[f.RuleID] = true
		}
		if got[ruleXWikiSolr] != run["Main/SolrSearch"] || got[ruleXWikiDatabase] != run["Main/DatabaseSearch"] {
			t.Errorf("%v: %v", run, rep.Findings)
		}
	}
}

// xwikiRegisterPrint is the Groovy a registration's first name prints.
var xwikiRegisterPrint = regexp.MustCompile(`println\((\d+)\*(\d+)\)`)

// TestXWikiRegister: a registration that runs the first name's Groovy in
// its success message is reported; one that shows the name as written
// isn't.
func TestXWikiRegister(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/":
				http.Redirect(w, r, "/xwiki/bin/view/Main/", http.StatusFound)
			case r.URL.Path == "/xwiki/bin/register/XWiki/XWikiRegister" && r.Method == http.MethodGet:
				fmt.Fprint(w, `<html><form><input name="register_first_name"><input name="form_token" value="tok1"></form></html>`)
			case r.URL.Path == "/xwiki/bin/register/XWiki/XWikiRegister":
				_ = r.ParseForm()
				first := r.PostForm.Get("register_first_name")
				out := first
				if m := xwikiRegisterPrint.FindStringSubmatch(first); m != nil && vulnerable && r.PostForm.Get("form_token") == "tok1" {
					a, _ := strconv.Atoi(m[1])
					b, _ := strconv.Atoi(m[2])
					out = strconv.Itoa(a * b)
				}
				fmt.Fprintf(w, "<html>%s Yawast: Registration successful.</html>", out)
			default:
				fmt.Fprint(w, `<html data-xwiki-rest-url="/xwiki/rest/wikis/xwiki/spaces/Main/pages/WebHome"></html>`)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, XWikiRegister{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleXWikiRegister)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
