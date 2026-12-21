package apps

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(ActiveMQAPI{}) }

const ruleActiveMQAPI = "app.activemq.cve-2024-32114"

// ActiveMQAPI checks Apache ActiveMQ Classic 6 for CVE-2024-32114 (6.0.0 to
// 6.1.1): its web console's /api context (Jolokia's JMX bridge and the
// message REST API) asks for no credentials by default, so anyone manages
// the broker: reads and purges queues, and through Jolokia invokes MBean
// operations (with CVE-2026-34197, code execution).
//
// On ActiveMQ's console (its title, or its realm, on the pages or on
// /admin/), it asks
// /api/jolokia/version, with the console's own Origin (Jolokia checks
// it): Jolokia's version answer, without credentials, is the finding. One
// GET request; it reads Jolokia's version. Validated on 6.1.1 and 6.1.2
// in test/labs/activemq-api.
type ActiveMQAPI struct{}

func (ActiveMQAPI) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.activemq-api",
		Name: "Apache ActiveMQ Jolokia and REST API without credentials (CVE-2024-32114)",
		Description: "On ActiveMQ's web console, asks /api/jolokia/version without credentials: an answer means the " +
			"broker's JMX operations and message API are open to anyone. One GET request.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "activemq", "java", "auth"},
		Rules:         []string{ruleActiveMQAPI},
	}
}

func (ActiveMQAPI) Run(ctx context.Context, env *engine.Env) error {
	activemq := false
	for _, ex := range pages(env) {
		if isActiveMQ(ex.Body, ex.Response.Header) {
			activemq = true
			break
		}
	}
	if !activemq {
		// The console's root redirects to /index.html: ask /admin/, which
		// names ActiveMQ (or its realm, when it wants credentials).
		ex, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/admin/"}).String())
		if err != nil || !isActiveMQ(ex.Body, ex.Response.Header) {
			return nil
		}
	}
	endpoint := env.Target.ResolveReference(&url.URL{Path: "/api/jolokia/version"}).String()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Origin", env.Target.Scheme+"://"+env.Target.Host)
	ex, err := env.HTTP.Do(req)
	if err != nil || ex.Response.StatusCode != http.StatusOK {
		return nil
	}
	var v struct {
		Request struct {
			Type string `json:"type"`
		} `json:"request"`
		Value struct {
			Agent    string `json:"agent"`
			Protocol string `json:"protocol"`
		} `json:"value"`
	}
	if json.Unmarshal(ex.Body, &v) != nil || v.Request.Type != "version" || v.Value.Agent == "" {
		return nil
	}
	ev := ex.Evidence()
	ev.Highlight = `"agent":"` + v.Value.Agent + `"`
	ev.Data = map[string]string{"jolokia": v.Value.Agent, "shown": "Jolokia answered its version without credentials: " +
		"the broker's MBean operations (and /api/message) are open to anyone"}
	env.Emit(finding.Finding{RuleID: ruleActiveMQAPI, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: endpoint, Method: http.MethodGet}, Evidence: ev})
	return nil
}

// isActiveMQ reports whether a page is ActiveMQ's web console (or its
// realm asking for credentials).
func isActiveMQ(body []byte, h http.Header) bool {
	return bytes.Contains(body, []byte("<title>Apache ActiveMQ")) || bytes.Contains(body, []byte(" : ActiveMQ Console</title>")) ||
		strings.Contains(h.Get("WWW-Authenticate"), "ActiveMQRealm")
}
