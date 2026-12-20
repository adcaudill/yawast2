package apps

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Liferay{}) }

const (
	ruleLiferayRedirect = "app.liferay.cve-2024-25608"
	ruleLiferayIconXSS  = "app.liferay.cve-2025-4388"
	ruleLiferayBlogsXSS = "app.liferay.cve-2025-4576"
)

// Liferay checks Liferay Portal for three flaws exploited in the wild
// (CISA KEV), each with one GET:
//
//   - CVE-2024-25608 (through 7.4.3.18): HtmlUtil.escapeRedirect lets an
//     external URL past when a U+FFFD separates it from the portal's own
//     host. forward_jsp.jsp's FORWARD_URL, http://<random>.invalid<U+FFFD>@
//     <the target's host>, redirected to that host under .invalid is the
//     finding.
//   - CVE-2025-4388 (through 7.4.3.131): the marketplace's icon.jsp
//     writes iconURL into an attribute unescaped.
//   - CVE-2025-4576 (through 7.4.3.133): blogs'
//     entry_cover_image_caption.jsp writes coverImageURL the same way.
//
// For the two reflections, the value closes the attribute and opens an
// element named for a random marker: that element in the page, unescaped,
// is the finding (nothing runs; the marker isn't script).
//
// It runs on Liferay (its Liferay-Portal header, or Liferay's JavaScript
// in a page). Validated on 7.4.3.18, 7.4.3.19 and 7.4.3.132 in
// test/labs/liferay74.
type Liferay struct{}

func (Liferay) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.liferay",
		Name: "Liferay Portal open redirect and reflected XSS (CVE-2024-25608, CVE-2025-4388, CVE-2025-4576)",
		Description: "On Liferay, asks forward_jsp.jsp to forward to an external host past escapeRedirect with a U+FFFD, and " +
			"sends a random element through the marketplace icon's iconURL and the blogs cover caption's coverImageURL: " +
			"the redirect, or the element unescaped, is the finding. GET requests only.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "liferay", "java", "xss", "redirect"},
		Rules:         []string{ruleLiferayRedirect, ruleLiferayIconXSS, ruleLiferayBlogsXSS},
	}
}

func isLiferay(ctx context.Context, env *engine.Env) bool {
	for _, ex := range pages(env) {
		if strings.Contains(ex.Response.Header.Get("Liferay-Portal"), "Liferay") || bytes.Contains(ex.Body, []byte("Liferay.authToken")) {
			return true
		}
	}
	root, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/"}).String())
	return err == nil && (strings.Contains(root.Response.Header.Get("Liferay-Portal"), "Liferay") ||
		bytes.Contains(root.Body, []byte("Liferay.authToken")))
}

func (Liferay) Run(ctx context.Context, env *engine.Env) error {
	if !isLiferay(ctx, env) {
		return nil
	}
	liferayRedirect(ctx, env)
	liferayReflect(ctx, env, ruleLiferayIconXSS, "/o/marketplace-app-manager-web/icon.jsp", "iconURL", "https:///")
	liferayReflect(ctx, env, ruleLiferayBlogsXSS, "/o/blogs-web/blogs/entry_cover_image_caption.jsp", "coverImageURL", "")
	return nil
}

// liferayRedirect asks forward_jsp.jsp to forward past escapeRedirect.
func liferayRedirect(ctx context.Context, env *engine.Env) {
	host := "yawast" + strings.ToLower(inject.Token(10)) + ".invalid"
	raw := "/html/common/forward_jsp.jsp?FORWARD_URL=http://" + host + "%EF%BF%BD@" + env.Target.Hostname()
	u, err := env.Target.Parse(raw)
	if err != nil {
		return
	}
	ex, err := env.HTTP.Get(ctx, u.String())
	if err != nil {
		return
	}
	loc := ex.Response.Header.Get("Location")
	if ex.Response.StatusCode < 300 || ex.Response.StatusCode >= 400 || !strings.HasPrefix(loc, "http://"+host) {
		return
	}
	ev := ex.Evidence()
	ev.Payload = raw
	ev.Highlight = "Location: " + loc
	ev.Data = map[string]string{"shown": "FORWARD_URL naming another host before a U+FFFD and the portal's own host " +
		"was redirected to that other host (" + host + "): escapeRedirect let it past"}
	env.Emit(finding.Finding{RuleID: ruleLiferayRedirect, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: u.String(), Method: http.MethodGet, Parameter: "FORWARD_URL", ParameterIn: "query"},
		Evidence: ev})
}

// liferayReflect sends a random element through param of the JSP at
// jspPath and reports it if the page writes it unescaped.
func liferayReflect(ctx context.Context, env *engine.Env, rule, jspPath, param, prefix string) {
	tag := "yw" + strings.ToLower(inject.Letters(10))
	value := prefix + `"><` + tag + `>`
	u := env.Target.ResolveReference(&url.URL{Path: jspPath, RawQuery: param + "=" + url.QueryEscape(value)})
	ex, err := env.HTTP.Get(ctx, u.String())
	if err != nil || ex.Response.StatusCode != http.StatusOK ||
		!strings.Contains(ex.Response.Header.Get("Content-Type"), "text/html") || !bytes.Contains(ex.Body, []byte(`"><`+tag+`>`)) {
		return
	}
	ev := ex.Evidence()
	ev.Payload = param + "=" + value
	ev.Highlight = "<" + tag + ">"
	ev.Data = map[string]string{"shown": param + " closed its attribute and opened an element named for a random marker (<" +
		tag + ">), written into the page unescaped: a script there runs in the portal's origin"}
	env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: u.String(), Method: http.MethodGet, Parameter: param, ParameterIn: "query"}, Evidence: ev})
}
