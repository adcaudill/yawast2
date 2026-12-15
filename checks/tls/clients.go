package tlscheck

import (
	"context"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/tlsprobe"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Clients{}) }

const ruleClientFails = "tls.client.cannot-connect"

// Clients simulates real clients' handshakes with the server, from the
// enumeration tls.config made (nothing is sent): for each client profile
// (ClientHellos captured from current browsers, Apple's URLSession, Java,
// OpenSSL, Python, Node.js, and Go, and a few older libraries), the
// protocol, cipher suite, and group it would negotiate, or why it can't
// connect. The results are an observation; a current client that can't
// connect is a finding.
type Clients struct{}

func (Clients) Meta() engine.Meta {
	return engine.Meta{
		ID:   "tls.clients",
		Name: "TLS client simulation",
		Description: "Works out, from the enumeration (nothing sent), the protocol, suite, and group each of a set of real " +
			"clients would negotiate (their ClientHellos captured from the clients), and reports current clients that can't connect.",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Passive,
		Tags:          []string{"tls"},
		Rules:         []string{ruleClientFails},
		Observes:      []string{"tls.clients"},
	}
}

func (Clients) Run(_ context.Context, env *engine.Env) error {
	res, ok := engine.Get(env.KB, facts.TLSScan)
	if !ok || res == nil || res.Partial || len(res.Versions) == 0 {
		return nil
	}
	reg, err := tlsprobe.Default()
	if err != nil {
		return nil
	}
	profiles, err := tlsprobe.Clients()
	if err != nil {
		return err
	}
	addr := ""
	if info, ok := engine.Get(env.KB, facts.TLS); ok {
		addr = info.Addr
	}
	var items, failed []string
	data := map[string]string{}
	for _, c := range profiles {
		n := tlsprobe.Simulate(res, reg, c)
		line := ""
		if n.OK {
			parts := []string{tlsprobe.VersionName(n.Version), reg.SuiteName(n.Suite)}
			if n.Group != 0 {
				parts = append(parts, reg.Group(n.Group).Name)
			}
			line = strings.Join(parts, ", ")
		} else {
			line = "can't connect: " + n.Reason
			if c.Current() {
				failed = append(failed, c.Name+" ("+n.Reason+")")
			}
		}
		items = append(items, c.Name+": "+line)
		data[c.ID] = line
	}
	env.Observe(finding.Observation{Kind: "tls.clients", Subject: addr, Value: "simulated", Items: items, Data: data})
	if len(failed) > 0 {
		host := addr
		if host == "" {
			host = env.Target.Host
		}
		emit(env, finding.Finding{RuleID: ruleClientFails, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: siteURL(env, host)},
			Evidence: finding.Evidence{Data: map[string]string{"clients": strings.Join(failed, "; "),
				"how": "simulated from the server's protocols, suites, and groups: these clients have nothing in common with it"}}})
	}
	return nil
}
