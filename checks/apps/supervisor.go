package apps

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Supervisor{}) }

const ruleSupervisor = "app.supervisor.cve-2017-11610"

// supervisorWalk is a method name that walks from Supervisor's RPC
// namespace into Python's os.path: before 3.3.3 (3.2.4, 3.1.4, 3.0.1)
// dotted names were resolved attribute by attribute.
const supervisorWalk = "supervisor.supervisord.options.warnings.linecache.os.path.basename"

// Supervisor checks Supervisor's XML-RPC interface for CVE-2017-11610:
// method names walk attribute by attribute into the modules Supervisor
// imports, so a call reaches os.system, and anyone who can call the
// interface (often open: no username is set by default) runs commands.
// Exploited widely.
//
// On Supervisor's web interface (its "Supervisor Status" page or Medusa
// server header), it calls os.path.basename through that walk with a
// random marker: the marker returned means any function can be called.
// basename only returns its argument's last part. Validated on 3.3.2 and
// 3.3.3 in test/labs/supervisor.
type Supervisor struct{}

func (Supervisor) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.supervisor",
		Name: "Supervisor XML-RPC code execution (CVE-2017-11610)",
		Description: "On Supervisor's web interface, calls os.path.basename through the XML-RPC method name " +
			"supervisor.supervisord.options.warnings.linecache.os.path: a random marker returned means any function " +
			"(os.system) can be called. Nothing runs.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "supervisor", "python", "rce"},
		Rules:         []string{ruleSupervisor},
	}
}

func (Supervisor) Run(ctx context.Context, env *engine.Env) error {
	supervisor := false
	for _, ex := range pages(env) {
		if strings.HasPrefix(ex.Response.Header.Get("Server"), "Medusa") || bytes.Contains(ex.Body, []byte("<title>Supervisor Status")) {
			supervisor = true
			break
		}
	}
	if !supervisor {
		return nil
	}
	m := make([]byte, 6)
	_, _ = rand.Read(m)
	marker := "yawast" + hex.EncodeToString(m)
	body := `<?xml version="1.0"?><methodCall><methodName>` + supervisorWalk + `</methodName>` +
		`<params><param><string>/tmp/` + marker + `</string></param></params></methodCall>`
	rpc := env.Target.ResolveReference(&url.URL{Path: "/RPC2"}).String()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rpc, strings.NewReader(body))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "text/xml")
	ex, err := env.HTTP.Do(req)
	want := "<string>" + marker + "</string>"
	if err != nil || !bytes.Contains(ex.Body, []byte(want)) {
		return nil
	}
	ev := ex.Evidence()
	ev.Payload = body
	ev.Highlight = marker
	ev.Data = map[string]string{"method": supervisorWalk,
		"shown": "os.path.basename, reached through the method name, returned the random marker"}
	env.Emit(finding.Finding{RuleID: ruleSupervisor, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: rpc, Method: http.MethodPost, Parameter: "methodName", ParameterIn: "body"},
		Evidence: ev})
	return nil
}
