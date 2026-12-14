package auth

import (
	"bytes"
	"context"
	"net/http"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(XSSI{}) }

const ruleXSSI = "auth.xssi"

// XSSI finds scripts that carry the signed-in user's data (ASVS V3.5.7):
// a script of the site's, fetched with the session, that names the scan's
// account (its username or email address), which the same script fetched
// without credentials doesn't. Any site can include a script with a
// <script> tag, and the visitor's browser sends the cookies with it, so
// another site's page reads what it defines: cross-site script inclusion.
type XSSI struct{}

func (XSSI) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.xssi",
		Name: "Cross-site script inclusion",
		Description: "In signed-in scans, finds the site's scripts that name the signed-in account (its username or " +
			"email address) with the session and not without it: another site's page can include them and read it.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"auth"},
		Rules:         []string{ruleXSSI},
	}
}

// scriptType reports a response browsers run when a page includes it with
// <script>: a JavaScript type (JSON isn't run, with nosniff or without).
func scriptType(ex *httpx.Exchange) bool {
	ct := strings.ToLower(ex.Response.Header.Get("Content-Type"))
	return strings.Contains(ct, "javascript") || strings.Contains(ct, "ecmascript")
}

func (XSSI) Run(ctx context.Context, env *engine.Env) error {
	if _, ok := engine.Get(env.KB, facts.Session); !ok {
		return nil
	}
	who := ownIdentity(env)
	if len(who) == 0 {
		return nil
	}
	seen := map[string]bool{}
	for _, ex := range engine.Slice(env.KB, facts.Scripts) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		u := ex.Request.URL
		if !strings.EqualFold(u.Host, env.Target.Host) || seen[u.String()] || ex.Response.StatusCode != http.StatusOK || !scriptType(ex) {
			continue
		}
		seen[u.String()] = true
		name := ""
		low := bytes.ToLower(ex.Body)
		for _, w := range who {
			if bytes.Contains(low, []byte(w)) {
				name = w
				break
			}
		}
		if name == "" {
			continue
		}
		anon, err := env.HTTP.Get(httpx.Anonymous(ctx), u.String())
		if err != nil || bytes.Contains(bytes.ToLower(anon.Body), []byte(name)) {
			continue // the same for anyone: not the user's
		}
		ev := ex.Evidence()
		ev.Highlight = name
		ev.Data = map[string]string{"account": name, "content_type": ex.Response.Header.Get("Content-Type"),
			"without_session": http.StatusText(anon.Response.StatusCode)}
		env.Emit(finding.Finding{RuleID: ruleXSSI, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: u.String(), Method: http.MethodGet}, Key: u.Path, Evidence: ev})
	}
	return nil
}
