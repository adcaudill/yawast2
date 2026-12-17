package apps

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(ShiroBypass{}) }

const (
	ruleShiroBypass = "app.shiro.cve-2020-1957" //nolint:gosec // a rule ID, not a credential
	maxShiroPages   = 5
)

// shiroPrefixes are the path prefixes Shiro (before 1.5.2) and Spring read
// differently: Shiro matches its rules against /yawast/.. (or /), which
// no rule protects, while Spring drops the ;-parameter and serves the
// page.
var shiroPrefixes = []string{"/yawast/..;", "/;"}

// ShiroBypass checks Apache Shiro under Spring for CVE-2020-1957 (before
// 1.5.2): Shiro and Spring read a path with ;-parameters and dot segments
// differently, so /yawast/..;/admin/page passes Shiro's rules (it sees
// /yawast/..) and reaches Spring's /admin/page, without signing in.
//
// On Java sites, it takes pages the scan saw redirected to a sign-in page
// (a few), and asks for each with those prefixes: a page served (200)
// that way, and redirected again without them, is reported. GET requests
// only. Validated on a Spring Boot app guarded by Shiro 1.5.1 and 1.5.2 in
// test/labs/shiro.
type ShiroBypass struct{}

func (ShiroBypass) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.shiro-bypass",
		Name: "Apache Shiro authentication bypass (CVE-2020-1957)",
		Description: "On Java sites, asks for pages that redirected to a sign-in again as /yawast/..;/page and /;/page: " +
			"served that way, and redirected without, Shiro's rules can be passed. GET requests only.",
		Phase:         engine.PhaseActive,
		Requires:      []engine.Requirement{stack.Shows(stack.Language, "java")},
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "shiro", "java", "auth"},
		Rules:         []string{ruleShiroBypass},
	}
}

// toSignIn is a redirect to a sign-in page.
func toSignIn(ex *httpx.Exchange) bool {
	if ex.Response.StatusCode/100 != 3 {
		return false
	}
	loc := strings.ToLower(ex.Response.Header.Get("Location"))
	return strings.Contains(loc, "login") || strings.Contains(loc, "signin") || strings.Contains(loc, "sign-in")
}

func (ShiroBypass) Run(ctx context.Context, env *engine.Env) error {
	var protected []*url.URL
	seen := map[string]bool{}
	for _, ex := range pages(env) {
		u := ex.Request.URL
		if len(protected) >= maxShiroPages || seen[u.Path] || ex.Request.Method != http.MethodGet || u.Path == "/" || !toSignIn(ex) {
			continue
		}
		seen[u.Path] = true
		protected = append(protected, u)
	}
	for _, u := range protected {
		for _, prefix := range shiroPrefixes {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			probe := *u
			probe.Path = prefix + u.Path
			probe.RawPath = probe.Path
			ex, err := env.HTTP.Get(ctx, probe.String())
			if err != nil || ex.Response.StatusCode != http.StatusOK {
				continue
			}
			plain, err := env.HTTP.Get(ctx, u.String())
			if err != nil || !toSignIn(plain) {
				break // not redirected any more: nothing to compare
			}
			ev := ex.Evidence()
			ev.Payload = probe.Path
			ev.Data = map[string]string{"page": u.Path,
				"shown": "served (200) as " + probe.Path + "; as " + u.Path + ", redirected (" + strconv.Itoa(plain.Response.StatusCode) +
					") to " + plain.Response.Header.Get("Location")}
			env.Emit(finding.Finding{RuleID: ruleShiroBypass, Confidence: finding.ConfidenceCertain,
				Location: finding.Location{URL: probe.String(), Method: http.MethodGet}, Evidence: ev})
			return nil
		}
	}
	return nil
}
