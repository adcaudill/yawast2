package apps

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(ElasticsearchScripting{}) }

const (
	ruleESMVEL   = "app.elasticsearch.cve-2014-3120"
	ruleESGroovy = "app.elasticsearch.cve-2015-1427"
)

// ElasticsearchScripting checks Elasticsearch 1.x for scripts in search
// requests that run Java, without credentials:
//
//   - CVE-2014-3120 (before 1.2.0): dynamic MVEL scripts are on by
//     default, and MVEL has no sandbox. Shown by an MVEL script field
//     computing a product.
//   - CVE-2015-1427 (1.3.0 to 1.3.7, 1.4.0 to 1.4.2): the Groovy sandbox
//     lets scripts reach classes by reflection. Shown by a Groovy script
//     field that reaches java.util.Locale through Class.forName and
//     returns the default locale after a marker; the sandbox lets
//     arithmetic through on fixed releases too, so only reflection tells.
//
// Script fields run on search hits, so it needs a document: it searches
// for one (size 1) and reports that it couldn't test an empty cluster. On
// Elasticsearch (its root's "You Know, for Search"), searches only: it
// computes a number and reads the default locale; nothing changes.
// Validated on 1.1.1, 1.4.2, and 1.6.0 in test/labs/elasticsearch.
type ElasticsearchScripting struct{}

func (ElasticsearchScripting) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.elasticsearch-scripting",
		Name: "Elasticsearch search scripts run Java (CVE-2014-3120, CVE-2015-1427)",
		Description: "On Elasticsearch, searches with script fields: an MVEL script computing a product, and a Groovy " +
			"script reaching java.util.Locale by reflection; their results mean search requests run Java. Searches only.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "elasticsearch", "java", "rce"},
		Rules:         []string{ruleESMVEL, ruleESGroovy},
	}
}

// esSearch is a search for one hit with a script field.
func esSearch(ctx context.Context, env *engine.Env, search, lang, script string) (*httpx.Exchange, []any) {
	body, _ := json.Marshal(map[string]any{"size": 1, "script_fields": map[string]any{
		"yawast": map[string]string{"lang": lang, "script": script}}})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, search, bytes.NewReader(body))
	if err != nil {
		return nil, nil
	}
	ex, err := env.HTTP.Do(req)
	if err != nil {
		return nil, nil
	}
	var r struct {
		Hits struct {
			Hits []struct {
				Fields map[string][]any `json:"fields"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if json.Unmarshal(ex.Body, &r) != nil || len(r.Hits.Hits) == 0 {
		return ex, nil
	}
	return ex, r.Hits.Hits[0].Fields["yawast"]
}

func (ElasticsearchScripting) Run(ctx context.Context, env *engine.Env) error {
	root, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/"}).String())
	if err != nil || !bytes.Contains(root.Body, []byte("You Know, for Search")) {
		return nil
	}
	search := env.Target.ResolveReference(&url.URL{Path: "/_search"}).String()
	// A document for the scripts to run on.
	if ex, err := env.HTTP.Get(ctx, search+"?size=1"); err != nil || !bytes.Contains(ex.Body, []byte(`"_id"`)) {
		env.Note("Elasticsearch scripting not tested: no documents to run a script field on")
		return nil
	}
	a, b := airflowFactor(), airflowFactor()
	if ex, vals := esSearch(ctx, env, search, "mvel", fmt.Sprintf("%d*%d", a, b)); len(vals) == 1 && fmt.Sprint(vals[0]) == strconv.FormatInt(a*b, 10) {
		emitES(env, ruleESMVEL, ex, search, fmt.Sprintf("mvel: %d*%d", a, b), strconv.FormatInt(a*b, 10),
			"an MVEL script field computed the product")
	}
	m := make([]byte, 6)
	_, _ = rand.Read(m)
	marker := "yawast" + hex.EncodeToString(m) + "-"
	script := `"` + marker + `" + java.lang.Math.class.forName("java.util.Locale").getMethod("getDefault").invoke(null).toString()`
	if ex, vals := esSearch(ctx, env, search, "groovy", script); len(vals) == 1 {
		if s, ok := vals[0].(string); ok && len(s) > len(marker) && s[:len(marker)] == marker {
			emitES(env, ruleESGroovy, ex, search, "groovy: "+script, s,
				"a Groovy script field reached java.util.Locale by reflection, past the sandbox, and returned the default locale")
		}
	}
	return nil
}

func emitES(env *engine.Env, rule string, ex *httpx.Exchange, search, payload, highlight, how string) {
	ev := ex.Evidence()
	ev.Payload = payload
	ev.Highlight = highlight
	ev.Data = map[string]string{"shown": how}
	env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: search, Method: http.MethodPost, Parameter: "script_fields", ParameterIn: "body"},
		Evidence: ev})
}
