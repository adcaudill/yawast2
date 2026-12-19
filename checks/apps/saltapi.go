package apps

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(SaltAPI{}) }

const ruleSaltSSHAuth = "app.salt.cve-2020-25592"

// SaltAPI checks Salt's REST API (rest_cherrypy) for CVE-2020-25592: before
// 3002.1 (3001.3, 3000.5, 2019.2.7) /run's SSH client took any token
// without checking it, so anyone runs it, and its ssh_priv was then put in
// a shell command as given (CVE-2020-16846): code execution as the master's
// user.
//
// On a site whose root is the API's (its "Welcome" and client list, the ssh
// client among them), it posts /run with the SSH client, a random token of
// hex digits, and a target and roster that match nothing, so the client
// returns before connecting anywhere or generating a key; then the same
// with a token of letters, which the API refuses as a bad token either way.
// The first answered without a 401 while the second is refused means the
// token wasn't checked. Nothing runs. Validated on 3002 and 3002.1 in
// test/labs/salt-api.
type SaltAPI struct{}

func (SaltAPI) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.salt-api",
		Name: "Salt API SSH client without authentication (CVE-2020-25592)",
		Description: "On Salt's REST API (its root's client list), posts /run with the SSH client, a random hex token, " +
			"and a target that matches nothing, and the same with a malformed token: the first answered past " +
			"authentication while the second is refused means any token is taken. Nothing runs.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "salt", "python", "rce"},
		Rules:         []string{ruleSaltSSHAuth},
	}
}

func (SaltAPI) Run(ctx context.Context, env *engine.Env) error {
	root := env.Target.ResolveReference(&url.URL{Path: "/"}).String()
	home, err := env.HTTP.Get(ctx, root)
	if err != nil || home.Response.StatusCode != http.StatusOK {
		return nil
	}
	var welcome struct {
		Return  string   `json:"return"`
		Clients []string `json:"clients"`
	}
	if json.Unmarshal(home.Body, &welcome) != nil || welcome.Return != "Welcome" || !contains(welcome.Clients, "ssh") {
		return nil
	}
	endpoint := env.Target.ResolveReference(&url.URL{Path: "/run"}).String()
	run := func(token string) (*http.Request, error) {
		form := url.Values{"token": {token}, "client": {"ssh"}, "fun": {"test.ping"},
			"tgt": {"yw-" + strings.ToLower(inject.Letters(10))}, "roster": {"yw-" + strings.ToLower(inject.Letters(10))}}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")
		return req, nil
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	hexToken := hex.EncodeToString(b)
	req, err := run(hexToken)
	if err != nil {
		return nil
	}
	ex, err := env.HTTP.Do(req)
	if err != nil || ex.Response.StatusCode == http.StatusUnauthorized || ex.Response.StatusCode == http.StatusForbidden {
		return nil
	}
	creq, err := run("yw" + strings.ToLower(inject.Letters(14)))
	if err != nil {
		return nil
	}
	ctl, err := env.HTTP.Do(creq)
	if err != nil || ctl.Response.StatusCode != http.StatusUnauthorized {
		return nil // not the API's token check telling them apart
	}
	ev := ex.Evidence()
	ev.Payload = "token=" + hexToken + "&client=ssh&fun=test.ping&tgt=<no such target>"
	ev.Related = append(ev.Related, ctl.Exchange("A malformed token, refused (401)"))
	ev.Data = map[string]string{"status": http.StatusText(ex.Response.StatusCode),
		"shown": "the SSH client ran on a made-up token (answered past authentication), while a malformed token was " +
			"refused: the API doesn't check the token for the SSH client, which also puts ssh_priv in a shell command " +
			"(CVE-2020-16846)"}
	env.Emit(finding.Finding{RuleID: ruleSaltSSHAuth, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: endpoint, Method: http.MethodPost, Parameter: "token", ParameterIn: "body"},
		Evidence: ev})
	return nil
}
