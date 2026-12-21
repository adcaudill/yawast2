package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// jiraSite answers as Jira at version; resource and semicolon serve
// web.xml through each path, and contact turns the contact form on.
func jiraSite(version string, resource, semicolon, contact bool) http.Handler {
	webXML := `<?xml version="1.0"?><web-app><display-name>Atlassian JIRA Web Application</display-name></web-app>`
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.EscapedPath()
		switch {
		case p == "/login.jsp":
			fmt.Fprintf(w, `<meta name="application-name" content="JIRA"><meta name="ajs-version-number" content="%s">`, version)
		case resource && strings.HasPrefix(p, "/download/resources/") && strings.HasSuffix(p, "..::WEB-INF::web.xml"),
			semicolon && strings.HasPrefix(p, "/s/") && strings.HasSuffix(p, "/_/;/WEB-INF/web.xml"):
			fmt.Fprint(w, webXML)
		case r.URL.Path == "/secure/ContactAdministrators!default.jspa":
			if contact {
				fmt.Fprint(w, `<form id="contact-administrators" action="/secure/ContactAdministrators.jspa">`)
				return
			}
			fmt.Fprint(w, "Your Jira administrator has not yet configured this contact form.")
		default:
			http.NotFound(w, r)
		}
	})
}

func TestJira(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		version                      string
		resource, semicolon, contact bool
		want                         string
	}{
		{"8.1.0", true, true, true, "[cve-2019-11581:firm cve-2021-26086:certain cve-2026-21589:certain]"},
		{"8.1.0", true, true, false, "[cve-2021-26086:certain cve-2026-21589:certain]"}, // the form off
		{"8.5.14", true, false, true, "[cve-2026-21589:certain]"},                       // past CVE-2019-11581's fix
		{"10.3.26", false, false, false, "[]"},
	} {
		srv := httptest.NewServer(jiraSite(tt.version, tt.resource, tt.semicolon, tt.contact))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, Jira{})
		srv.Close()
		var got []string
		for _, f := range rep.Findings {
			got = append(got, strings.TrimPrefix(f.RuleID, "app.jira.")+":"+f.Confidence.String())
			if f.Evidence.Response != nil && strings.Contains(f.Evidence.Response.Body, "<web-app>") {
				t.Errorf("%s: web.xml kept in the evidence", tt.version)
			}
		}
		slices.Sort(got)
		if fmt.Sprint(got) != tt.want {
			t.Errorf("%s %v %v %v: %v, want %s", tt.version, tt.resource, tt.semicolon, tt.contact, got, tt.want)
		}
	}
}
