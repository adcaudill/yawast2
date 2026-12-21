package apps

import (
	"context"
	"net/http"
	"net/url"
	"regexp"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/versions"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(GoAnywhere{}) }

const (
	ruleGoAnywhereLicense  = "app.goanywhere.cve-2025-10035"
	ruleGoAnywhereResponse = "app.goanywhere.cve-2023-0669"
)

// goAnywhereTitle is the version every GoAnywhere page's title shows
// (<title>GoAnywhere 7.8.0), the login page's and the unlicensed page's.
var goAnywhereTitle = regexp.MustCompile(`<title>GoAnywhere (\d+\.\d+\.\d+)`)

// GoAnywhere checks Fortra GoAnywhere MFT for two deserialization flaws
// in its licensing servlets, exploited widely (CISA KEV, ransomware
// included), from the version its pages' titles show (firm: the proofs
// are the attacks):
//
//   - CVE-2025-10035 (before 7.8.4, and 7.6.3 on the long-term line): the
//     License Servlet deserializes a forged license response.
//   - CVE-2023-0669 (before 7.1.2): the License Response Servlet
//     deserializes its bundle parameter, without authentication.
//
// Validated on 7.8.0 in test/labs/goanywhere (VulnCheck's image).
type GoAnywhere struct{}

func (GoAnywhere) Meta() engine.Meta {
	return engine.Meta{
		ID:            "apps.goanywhere",
		Name:          "Fortra GoAnywhere MFT license servlet deserialization (CVE-2025-10035, CVE-2023-0669)",
		Description:   "On GoAnywhere, reports both licensing servlet flaws from the version its login page's title shows.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "goanywhere", "java", "deserialization"},
		Rules:         []string{ruleGoAnywhereLicense, ruleGoAnywhereResponse},
	}
}

func (GoAnywhere) Run(ctx context.Context, env *engine.Env) error {
	// The login page, or (unlicensed, where every page redirects there)
	// the unlicensed page: both carry the title.
	var ex *httpx.Exchange
	var m [][]byte
	for _, p := range []string{"/goanywhere/auth/Login.xhtml", "/goanywhere/license/Unlicensed.xhtml"} {
		e, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: p}).String())
		if err != nil {
			continue
		}
		if m = goAnywhereTitle.FindSubmatch(e.Body); m != nil {
			ex = e
			break
		}
	}
	if ex == nil {
		return nil
	}
	v, ok := versions.ParseVersion(string(m[1]))
	if !ok {
		return nil
	}
	for _, c := range []struct {
		rule, shown string
		fixed       []string
	}{
		{ruleGoAnywhereLicense, "the License Servlet deserializes a forged license response, running code (not tried)",
			[]string{"7.6.3", "7.8.4"}},
		{ruleGoAnywhereResponse, "the License Response Servlet deserializes its bundle parameter without authentication " +
			"(not tried)", []string{"7.1.2"}},
	} {
		fixed := goAnywhereAffected(v, c.fixed)
		if fixed == "" {
			continue
		}
		ev := ex.Evidence()
		ev.Highlight = string(m[0])
		ev.Data = map[string]string{"version": string(m[1]), "fixed": fixed, "shown": "GoAnywhere MFT " + string(m[1]) + ": " + c.shown}
		env.Emit(finding.Finding{RuleID: c.rule, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: ex.Request.URL.String(), Method: http.MethodGet}, Evidence: ev})
	}
	return nil
}

// goAnywhereAffected: 7.6.3 fixed the long-term 7.6 line, 7.8.4 everything
// after it; for a single fix, anything before it.
func goAnywhereAffected(v versions.Version, fixed []string) string {
	last, _ := versions.ParseVersion(fixed[len(fixed)-1])
	if versions.Compare(v, last) >= 0 {
		return ""
	}
	if len(fixed) == 2 {
		lts, _ := versions.ParseVersion(fixed[0])
		if v.Branch() == lts.Branch() && versions.Compare(v, lts) >= 0 {
			return "" // the long-term line, fixed
		}
		if v.Branch() == lts.Branch() || versions.Compare(v, lts) < 0 {
			return fixed[0]
		}
	}
	return fixed[len(fixed)-1]
}
