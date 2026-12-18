package apps

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/javaser"
	"github.com/adcaudill/yawast2/internal/oob"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(JBossInvoker{}) }

const (
	ruleJBossReadOnly = "app.jboss.cve-2017-12149"
	ruleJBossJMX      = "app.jboss.cve-2015-7501"
)

// jbossInvokers are JBoss's HTTP invoker endpoints that deserialize the
// request body without credentials, and how each shows it read the
// object without --oob.
var jbossInvokers = []struct {
	path, rule string
	reads      func(*httpx.Exchange) (string, bool)
}{
	// ReadOnlyAccessFilter reads the object before anything else; the
	// Integer, read, fails its cast to MarshalledInvocation, which the
	// error page names.
	{"/invoker/readonly", ruleJBossReadOnly, func(ex *httpx.Exchange) (string, bool) {
		const cast = "cannot be cast to org.jboss.invocation.MarshalledInvocation"
		return cast, bytes.Contains(ex.Body, []byte(cast))
	}},
	// The invoker servlets answer with a serialized MarshalledValue.
	{"/invoker/JMXInvokerServlet", ruleJBossJMX, invokerAnswer},
	{"/invoker/EJBInvokerServlet", ruleJBossJMX, invokerAnswer},
}

func invokerAnswer(ex *httpx.Exchange) (string, bool) {
	ct := ex.Response.Header.Get("Content-Type")
	return "MarshalledValue", strings.Contains(ct, "java-serialized-object") && bytes.Contains(ex.Body, []byte("org.jboss.invocation"))
}

// JBossInvoker checks JBoss's HTTP invoker for deserialization without
// credentials: /invoker/readonly (CVE-2017-12149, JBoss AS 5 and 6, EAP 5)
// and the JMX and EJB invoker servlets (CVE-2015-7501, through the
// Commons Collections gadgets JBoss ships). Either runs code on the
// server; both are exploited widely.
//
// On JBoss (a header naming it), it posts a serialized java.lang.Integer
// to each endpoint: an answer showing the object was read is firm. With
// --oob it posts a URLDNS object (a HashMap holding a java.net.URL), whose
// deserialization looks a host up, which is certain. Nothing runs.
// Validated on JBoss AS 6.1.0, with and without the invoker, in
// test/labs/jboss.
type JBossInvoker struct{}

func (JBossInvoker) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.jboss-invoker",
		Name: "JBoss HTTP invoker deserialization (CVE-2017-12149, CVE-2015-7501)",
		Description: "On JBoss, posts a serialized Integer to /invoker/readonly and the JMX and EJB invoker servlets: " +
			"an answer showing it was read is firm; with --oob, a URLDNS object's DNS lookup is certain. Nothing runs.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "jboss", "java", "deserialization", "rce", "oob"},
		Rules:         []string{ruleJBossReadOnly, ruleJBossJMX},
	}
}

func jbossPost(ctx context.Context, env *engine.Env, endpoint string, body []byte) *httpx.Exchange {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/x-java-serialized-object")
	ex, err := env.HTTP.Do(req)
	if err != nil {
		return nil
	}
	return ex
}

func (JBossInvoker) Run(ctx context.Context, env *engine.Env) error {
	jboss := false
	for _, ex := range pages(env) {
		if strings.Contains(ex.Response.Header.Get("X-Powered-By"), "JBoss") || strings.Contains(ex.Response.Header.Get("Server"), "JBoss") {
			jboss = true
			break
		}
	}
	if !jboss {
		return nil
	}
	reported := map[string]bool{}
	for _, inv := range jbossInvokers {
		if reported[inv.rule] {
			continue
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		endpoint := env.Target.ResolveReference(&url.URL{Path: inv.path}).String()
		ex := jbossPost(ctx, env, endpoint, javaser.Integer)
		if ex == nil {
			continue
		}
		mark, ok := inv.reads(ex)
		if !ok {
			continue
		}
		reported[inv.rule] = true
		loc := finding.Location{URL: endpoint, Method: http.MethodPost, Parameter: "body", ParameterIn: "body"}
		if env.Settings.OOB != nil {
			sent := &inject.OOBProbe{}
			var payload string
			rule := inv.rule
			host, ok := env.OOBHost(func(is []oob.Interaction) (finding.Finding, bool) {
				return finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain, Location: loc,
					Evidence: inject.OOBEvidence(sent, payload, is, map[string]string{
						"object": "URLDNS (java.util.HashMap holding a java.net.URL): deserializing it looks the host up",
					})}, true
			})
			if ok {
				payload = "URLDNS http://" + host
				sent.Sent(jbossPost(ctx, env, endpoint, javaser.URLDNS(host)))
				continue // the lookup reports it
			}
		}
		ev := ex.Evidence()
		ev.Payload = base64.StdEncoding.EncodeToString(javaser.Integer)
		ev.Highlight = mark
		ev.Data = map[string]string{
			"object": "java.lang.Integer (10), serialized",
			"shown":  "the invoker read the posted object without credentials (" + mark + " in its answer)",
			"note":   "--oob confirms it, with a URLDNS object the server must deserialize to look up",
		}
		env.Emit(finding.Finding{RuleID: inv.rule, Confidence: finding.ConfidenceFirm, Location: loc, Evidence: ev})
	}
	return nil
}
