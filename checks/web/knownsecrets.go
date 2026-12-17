package web

import (
	"context"
	"net/http"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/knownkeys"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(KnownSecrets{}) }

const (
	ruleExpressSecret = "http.express.known-secret"
	ruleLaravelKey    = "http.laravel.known-key"
	ruleRailsSecret   = "http.rails.known-secret" //nolint:gosec // a rule ID, not a credential
)

// KnownSecrets checks the cookies a site sets for signatures and MACs
// made with secrets known to be used, shipped in documentation or
// products' example configuration: Express's signed cookies (express-session,
// cookie-parser, cookie-session), Laravel's encrypted cookies (APP_KEY),
// and Rails's session cookie (secret_key_base, in each format Rails has
// used). Each is verified offline against yawast's lists of those keys;
// nothing forged is sent. Whoever knows the key can forge what the site
// trusts: sessions, and with Laravel and older Rails, serialized objects
// it unserializes. Validated against cookies the frameworks' own libraries
// made, and real apps in test/labs/known-secrets.
type KnownSecrets struct{}

func (KnownSecrets) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.known-secrets",
		Name: "Cookies signed with a known framework secret (Express, Laravel, Rails)",
		Description: "Checks the cookies the site sets, offline, for signatures and MACs made with secrets known to be " +
			"used: Express's signed cookies, Laravel's encrypted cookies (APP_KEY), and Rails's session cookie " +
			"(secret_key_base). Sends nothing.",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Passive,
		Tags:          []string{"http", "session", "cookies"},
		Rules:         []string{ruleExpressSecret, ruleLaravelKey, ruleRailsSecret},
	}
}

func (KnownSecrets) Run(_ context.Context, env *engine.Env) error {
	done := map[string]bool{} // by rule: one finding each
	for _, ex := range facts.SortedPages(env.KB) {
		cookies := ex.Response.Cookies()
		values := map[string]string{}
		for _, c := range cookies {
			values[c.Name] = c.Value
		}
		for _, c := range cookies {
			rule, m, ok := knownCookie(c, values)
			if !ok || done[rule] {
				continue
			}
			done[rule] = true
			emitKnownSecret(env, ex, rule, c.Name, m)
		}
	}
	return nil
}

// knownCookie verifies one cookie against the known keys of each
// framework whose format it has.
func knownCookie(c *http.Cookie, all map[string]string) (string, knownkeys.Match, bool) {
	if m, ok := knownkeys.LaravelKey(c.Value); ok {
		return ruleLaravelKey, m, true
	}
	if m, ok := knownkeys.ExpressSigned(c.Value); ok {
		return ruleExpressSecret, m, true
	}
	// cookie-session: the value, and its signature in name.sig.
	if name, ok := strings.CutSuffix(c.Name, ".sig"); ok {
		if v, ok := all[name]; ok {
			if m, ok := knownkeys.ExpressKeygrip(name, v, c.Value); ok {
				return ruleExpressSecret, m, true
			}
		}
	}
	if strings.Contains(c.Value, "--") {
		if m, ok := knownkeys.RailsSession(c.Value); ok {
			return ruleRailsSecret, m, true
		}
	}
	return "", knownkeys.Match{}, false
}

func emitKnownSecret(env *engine.Env, ex *httpx.Exchange, rule, cookie string, m knownkeys.Match) {
	ev := ex.Evidence()
	ev.Highlight = cookie + "="
	ev.Data = map[string]string{"cookie": cookie, "key": m.Key.Secret, "key_source": m.Key.Source, "verified": m.Scheme}
	env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: ex.Request.URL.String(), Method: ex.Request.Method, Parameter: cookie, ParameterIn: "cookie"},
		Evidence: ev})
}
