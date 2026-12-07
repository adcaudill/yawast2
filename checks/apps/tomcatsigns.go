package apps

import (
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
)

// tomcatErrorPage matches Tomcat's default error page (ErrorReportValve),
// which names Tomcat only when showServerInfo is on: its title and the
// style block it always starts with.
var tomcatErrorPage = regexp.MustCompile(`<title>HTTP Status \d{3} [–-] [^<]*</title>\s*<style type="text/css">(?:body|h1|H1) \{font-family:Tahoma,Arial,sans-serif`)

// maxTomcatContexts bounds the application roots the Tomcat checks probe.
const maxTomcatContexts = 5

// showsTomcat reports whether a response shows Apache Tomcat (or another
// Java servlet container, for the cookie and extension signals).
func showsTomcat(ex *httpx.Exchange) bool {
	h := ex.Response.Header
	if ex.Response.StatusCode >= 400 && (strings.Contains(string(ex.Body), "Apache Tomcat/") || tomcatErrorPage.Match(ex.Body)) {
		return true
	}
	if strings.Contains(h.Get("Server"), "Apache-Coyote") {
		return true
	}
	for _, c := range h.Values("Set-Cookie") {
		if strings.HasPrefix(c, "JSESSIONID=") {
			return true
		}
	}
	// A JSP or Struts page that the server actually served.
	p := strings.ToLower(ex.Request.URL.Path)
	return ex.Response.StatusCode < 400 && (strings.HasSuffix(p, ".jsp") || strings.HasSuffix(p, ".do"))
}

// tomcatContexts returns the directories (ending in "/") where Tomcat
// applications appear to be served: the root, and the directory of each
// collected response that shows Tomcat, shallowest first. It returns nil if
// nothing shows Tomcat, so the Tomcat checks send no requests to other sites.
func tomcatContexts(env *engine.Env) []string {
	all := pages(env)
	for _, ex := range engine.Slice(env.KB, facts.ErrorPages) {
		if sameOrigin(env.Target, ex.Request.URL) {
			all = append(all, ex)
		}
	}
	dirs := map[string]bool{}
	for _, ex := range all {
		if !showsTomcat(ex) {
			continue
		}
		dirs["/"] = true
		if d := path.Dir(ex.Request.URL.Path); d != "/" && d != "." {
			dirs[d+"/"] = true
		}
	}
	out := make([]string, 0, len(dirs))
	for d := range dirs {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		if a, b := strings.Count(out[i], "/"), strings.Count(out[j], "/"); a != b {
			return a < b
		}
		return out[i] < out[j]
	})
	if len(out) > maxTomcatContexts {
		out = out[:maxTomcatContexts]
	}
	return out
}
