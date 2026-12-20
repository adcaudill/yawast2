package apps

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(JoomlaJCE{}) }

const ruleJoomlaJCE = "app.joomla.cve-2026-48907"

// JoomlaJCE checks Joomla's JCE editor for CVE-2026-48907 (before
// 2.9.99.5): JCE's administration tasks reach its controllers from the
// site's own index.php without checking who asks, so anyone creates and
// imports editor profiles (with a form token any page gives), and through
// a profile allowing PHP uploads runs code. Exploited widely (web shells).
//
// It asks the site for JCE's control panel feed task
// (index.php?option=com_jce&task=cpanel.feed), without credentials or a
// token: the feed answered as JSON is the finding (2.9.99.5 refuses it,
// redirecting). A read; nothing is created.
type JoomlaJCE struct{}

func (JoomlaJCE) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.joomla-jce",
		Name: "Joomla JCE administration tasks without credentials (CVE-2026-48907)",
		Description: "Asks the site for JCE's cpanel.feed administration task without credentials or a token: the feed " +
			"answered means anyone runs JCE's administration tasks, profile imports included. A read.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "joomla", "auth", "upload"},
		Rules:         []string{ruleJoomlaJCE},
	}
}

func (JoomlaJCE) Run(ctx context.Context, env *engine.Env) error {
	u := env.Target.ResolveReference(&url.URL{Path: "/index.php", RawQuery: "option=com_jce&task=cpanel.feed"})
	ex, err := env.HTTP.Get(ctx, u.String())
	if err != nil || ex.Response.StatusCode != http.StatusOK {
		return nil
	}
	var v struct {
		Feeds *[]json.RawMessage `json:"feeds"`
	}
	if json.Unmarshal(ex.Body, &v) != nil || v.Feeds == nil {
		return nil
	}
	ev := ex.Evidence()
	ev.Payload = "GET /index.php?option=com_jce&task=cpanel.feed"
	ev.Highlight = `"feeds"`
	ev.Data = map[string]string{"shown": "JCE's control panel task answered the site's index.php without credentials or a " +
		"token: its administration tasks, profile creation and import among them, run for anyone"}
	env.Emit(finding.Finding{RuleID: ruleJoomlaJCE, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: u.String(), Method: http.MethodGet}, Evidence: ev})
	return nil
}
