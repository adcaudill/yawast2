package apps

import (
	"context"
	"net/http"
	"net/url"
	"regexp"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/versions"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(HFS{}) }

const ruleHFSSession = "app.hfs.cve-2026-61500"

var hfsServer = regexp.MustCompile(`^HFS (3\.\d+\.\d+)`)

// HFS checks Rejetto's HTTP File Server 3 for CVE-2026-61500 (3.0.0 up to
// 3.2.1): without an explicit cookie_sign_keys, the key that signs session
// cookies comes from Math.random, and the login hands out other outputs of
// the same generator, so anyone who signs in attempts enough to recover its
// state forges an administrator's session, and runs code (plugins).
// Exploited in the wild.
//
// Recovering the generator's state is the attack itself, so the check
// reads the release from the Server header HFS sends ("HFS 3.2.0"):
// 3.0.0 up to 3.2.1 is the finding (firm). A site that set its own
// cookie_sign_keys isn't exposed, which the header doesn't show.
type HFS struct{}

func (HFS) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.hfs",
		Name: "Rejetto HFS 3 forgeable sessions (CVE-2026-61500)",
		Description: "Reads HFS 3's release from its Server header: 3.0.0 up to 3.2.1 signs session cookies with a key from " +
			"Math.random, whose outputs its login discloses, so anyone forges an administrator's session (firm).",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "hfs", "auth"},
		Rules:         []string{ruleHFSSession},
	}
}

func (HFS) Run(ctx context.Context, env *engine.Env) error {
	ex, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/"}).String())
	if err != nil {
		return nil
	}
	m := hfsServer.FindStringSubmatch(ex.Response.Header.Get("Server"))
	if m == nil {
		return nil
	}
	v, ok := versions.ParseVersion(m[1])
	if !ok {
		return nil
	}
	if fixed, _ := versions.ParseVersion("3.2.1"); versions.Compare(v, fixed) >= 0 {
		return nil
	}
	ev := ex.Evidence()
	ev.Highlight = "Server: " + ex.Response.Header.Get("Server")
	ev.Data = map[string]string{"version": m[1], "fixed": "3.2.1", "shown": "HFS " + m[1] + " signs its session cookies with a " +
		"key from Math.random unless cookie_sign_keys is set, and its login discloses outputs of the same generator (not " +
		"tried: recovering the generator's state is the attack)"}
	env.Emit(finding.Finding{RuleID: ruleHFSSession, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: ex.Request.URL.String(), Method: http.MethodGet}, Evidence: ev})
	return nil
}
