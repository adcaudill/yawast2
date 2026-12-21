package apps

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(ZabbixSetup{}) }

const ruleZabbixSetup = "app.zabbix.cve-2022-23134"

// zabbixDBForm is the setup wizard's database connection form: its
// database name field.
var zabbixDBForm = regexp.MustCompile(`<input[^>]+name="database"[^>]*>`)

// ZabbixSetup checks Zabbix's front end for CVE-2022-23134 (5.4.0 to
// 5.4.8, 5.0 before 5.0.19, 6.0 before 6.0.0rc2): after installation,
// setup.php still lets the guest user through at the wizard's last step,
// and the step comes from the client-side session cookie, taken unsigned
// where it has no session ID; at "step 6" it serves the wizard's database
// connection form, which writes the front end's configuration: anyone
// points Zabbix's front end at a database of theirs.
//
// On Zabbix (its pages), it asks setup.php as it is (refused: not logged
// in), then with a zbx_session cookie of {"step":6}: the database
// connection form served is the finding. Nothing is submitted. 5.4.9
// shows the finished install's last step only.
type ZabbixSetup struct{}

func (ZabbixSetup) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.zabbix-setup",
		Name: "Zabbix setup wizard after installation (CVE-2022-23134)",
		Description: "On Zabbix, asks setup.php with an unsigned session cookie at the wizard's last step: the " +
			"database connection form served (it's refused without) means anyone reconfigures the front end. " +
			"Nothing is submitted.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "zabbix", "php", "auth-bypass"},
		Rules:         []string{ruleZabbixSetup},
	}
}

func (ZabbixSetup) Run(ctx context.Context, env *engine.Env) error {
	zabbix := false
	for _, ex := range pages(env) {
		if strings.Contains(string(ex.Body), "Zabbix SIA") || strings.Contains(string(ex.Body), "zabbix.php") {
			zabbix = true
			break
		}
	}
	if !zabbix {
		return nil
	}
	base := env.Target.Path
	if !strings.HasSuffix(base, "/") {
		base = base[:strings.LastIndexByte(base, '/')+1]
	}
	setup := env.Target.ResolveReference(&url.URL{Path: base + "setup.php"}).String()
	plain, err := env.HTTP.Get(ctx, setup)
	if err != nil || zabbixDBForm.Match(plain.Body) {
		return nil // unreachable, or the wizard open anyway (not installed)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, setup, nil)
	if err != nil {
		return nil
	}
	cookie := base64.StdEncoding.EncodeToString([]byte(`{"step":6}`))
	req.Header.Set("Cookie", "zbx_session="+cookie)
	ex, err := env.HTTP.Do(req)
	if err != nil || ex.Response.StatusCode != http.StatusOK {
		return nil
	}
	m := zabbixDBForm.Find(ex.Body)
	if m == nil {
		return nil
	}
	ev := ex.Evidence()
	ev.Payload = "Cookie: zbx_session=" + cookie + ` ({"step":6})`
	ev.Highlight = string(m)
	ev.Related = append(ev.Related, plain.Exchange("Without the cookie"))
	ev.Data = map[string]string{"shown": "setup.php served the wizard's database connection form to a session cookie " +
		`of {"step":6}, unsigned, and refused the request without it`}
	env.Emit(finding.Finding{RuleID: ruleZabbixSetup, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: setup, Method: http.MethodGet, Parameter: "zbx_session", ParameterIn: "cookie"}, Evidence: ev})
	return nil
}
