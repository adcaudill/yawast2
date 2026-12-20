package apps

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(NexusJEXL{}) }

const ruleNexusJEXL = "app.nexus.cve-2019-7238"

// nexusJEXLTrue and nexusJEXLFalse reach Java's classes through reflection
// (what running code takes), and are true and false.
const (
	nexusJEXLTrue  = "233.class.forName('java.lang.Thread') != null"
	nexusJEXLFalse = "233.class.forName('java.lang.Thread') == null"
)

// NexusJEXL checks Nexus Repository Manager 3 for CVE-2019-7238 (through
// 3.14.0): the content selector preview (coreui_Component.previewAssets
// over /service/extdirect) needs no permission and evaluates a JEXL
// expression against the stored assets, with Java's classes reachable:
// anyone runs code on the server.
//
// It asks the preview for the assets of every repository where a JEXL
// expression holds, twice: one that reaches java.lang.Thread through
// reflection and is true, one that is false. Assets for the true one and
// none for the false one mean the expression ran. It needs one asset
// stored (a repository with nothing in it gives no answer either way).
// Reads only. 3.15.0 answers "User is not permitted".
type NexusJEXL struct{}

func (NexusJEXL) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.nexus-jexl",
		Name: "Nexus Repository content selector JEXL injection (CVE-2019-7238)",
		Description: "On Nexus Repository 3, previews content selectors without credentials with a JEXL expression that " +
			"reaches Java's classes, true then false: assets for one and none for the other mean anyone runs code. Reads only.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "nexus", "java", "rce", "injection"},
		Rules:         []string{ruleNexusJEXL},
	}
}

// nexusPreview asks previewAssets for the assets where expr holds.
func nexusPreview(ctx context.Context, env *engine.Env, endpoint, expr string) (*httpx.Exchange, int, bool) {
	body, _ := json.Marshal(map[string]any{"action": "coreui_Component", "method": "previewAssets", "type": "rpc", "tid": 8,
		"data": []any{map[string]any{"page": 1, "start": 0, "limit": 1,
			"sort": []any{map[string]string{"property": "name", "direction": "ASC"}},
			"filter": []any{map[string]string{"property": "repositoryName", "value": "*"},
				map[string]string{"property": "expression", "value": expr},
				map[string]string{"property": "type", "value": "jexl"}}}}})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, 0, false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	ex, err := env.HTTP.Do(req)
	if err != nil {
		return nil, 0, false
	}
	var r struct {
		Result struct {
			Total   int  `json:"total"`
			Success bool `json:"success"`
		} `json:"result"`
	}
	if json.Unmarshal(ex.Body, &r) != nil || !r.Result.Success {
		return ex, 0, false
	}
	return ex, r.Result.Total, true
}

func (NexusJEXL) Run(ctx context.Context, env *engine.Env) error {
	endpoint := env.Target.ResolveReference(&url.URL{Path: "/service/extdirect"}).String()
	yes, n, ok := nexusPreview(ctx, env, endpoint, nexusJEXLTrue)
	if !ok {
		return nil // not Nexus, or the preview refused
	}
	if n == 0 {
		env.Note("Nexus answered the content selector preview without credentials, but has no stored assets to tell a true expression from a false one (CVE-2019-7238 not decided)")
		return nil
	}
	no, m, ok := nexusPreview(ctx, env, endpoint, nexusJEXLFalse)
	if !ok || m != 0 {
		return nil
	}
	ev := yes.Evidence()
	ev.Payload = nexusJEXLTrue
	ev.Related = append(ev.Related, no.Exchange("The false expression: no assets"))
	ev.Data = map[string]string{"assets": strconv.Itoa(n),
		"shown": "the content selector preview, without credentials, returned assets for a JEXL expression that reaches " +
			"java.lang.Thread through reflection and is true, and none for the same expression made false: the JEXL ran, Java's classes within reach"}
	env.Emit(finding.Finding{RuleID: ruleNexusJEXL, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: endpoint, Method: http.MethodPost, Parameter: "expression", ParameterIn: "body"}, Evidence: ev})
	return nil
}
