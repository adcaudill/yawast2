package apps

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/javaser"
	"github.com/adcaudill/yawast2/internal/oob"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(OFBiz{}) }

const (
	ruleOFBizBypass     = "app.ofbiz.cve-2023-51467" //nolint:gosec // a rule ID, not a credential
	ruleOFBizXMLRPC     = "app.ofbiz.cve-2020-9496"
	ruleOFBizXMLRPCAuth = "app.ofbiz.cve-2023-49070"

	// ofbizBypass is the query that signs nothing in, yet passes OFBiz's
	// login check before 18.12.11 (CVE-2023-51467).
	ofbizBypass = "USERNAME=&PASSWORD=yawast&requirePasswordChange=Y"
)

var (
	// ofbizPage recognizes OFBiz's pages: its footer, or its visitor cookie.
	ofbizPage = regexp.MustCompile(`Apache OFBiz\.</a>|component://common/widget/CommonScreens\.xml`)
	// ofbizPong is the ping request's answer.
	ofbizPong = regexp.MustCompile(`^\s*PONG\s*$`)
)

// OFBiz checks Apache OFBiz for what Metasploit's
// apache_ofbiz_deserialization chains:
//
//   - CVE-2023-51467 (before 18.12.11): a request with an empty USERNAME,
//     any PASSWORD, and requirePasswordChange=Y passes the login check
//     without signing in. Shown on /webtools/control/ping, which answers
//     PONG once signed in and the login page otherwise: the login page
//     without the parameters, PONG with them.
//   - CVE-2020-9496 (before 17.12.04): /webtools/control/xmlrpc takes
//     requests without credentials and deserializes the Java objects they
//     carry (<ex:serializable>), and OFBiz's libraries hold gadget chains
//     to code execution.
//   - CVE-2023-49070 (18.12.09 and earlier): XML-RPC is still there, behind
//     the login check, which the bypass passes.
//
// For XML-RPC, with --oob it sends a URLDNS object (a HashMap holding a
// java.net.URL, only JDK classes): deserializing it makes the server look
// the callback host up, and nothing else happens. Without --oob, XML-RPC
// answering a harmless object (java.lang.Integer) with a methodResponse
// is firm: OFBiz removed XML-RPC in 18.12.10, and every release that has
// it deserializes, unauthenticated before 17.12.04 and behind the login
// check (which the bypass passes) after. Validated on 17.12.01, 18.12.09,
// 18.12.10, and 18.12.14 in test/labs/ofbiz.
type OFBiz struct{}

func (OFBiz) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.ofbiz",
		Name: "Apache OFBiz authentication bypass and XML-RPC deserialization (CVE-2023-51467, CVE-2020-9496, CVE-2023-49070)",
		Description: "On Apache OFBiz, asks /webtools/control/ping with and without requirePasswordChange=Y (the " +
			"authentication bypass), and sends XML-RPC a harmless serialized object, without credentials and through " +
			"the bypass: with --oob, a URLDNS object that only makes the server look up the callback host.",
		Phase:    engine.PhaseActive,
		Requires: []engine.Requirement{stack.Needs(stack.Language, "java")},
		// The bypass before 18.12.11; XML-RPC until 18.12.10.
		Affects:       []engine.Affected{{Product: "apache_ofbiz", Versions: []string{"<18.12.11"}}},
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "ofbiz", "java", "auth", "deserialization"},
		Rules:         []string{ruleOFBizBypass, ruleOFBizXMLRPC, ruleOFBizXMLRPCAuth},
	}
}

// ofbizBase is the base URL of the OFBiz install (what comes before
// /webtools/), from the collected pages, or by asking for webtools' main
// page once.
func ofbizBase(ctx context.Context, env *engine.Env) *url.URL {
	for _, ex := range pages(env) {
		if !ofbizPage.Match(ex.Body) && !strings.Contains(ex.Response.Header.Get("Set-Cookie"), "OFBiz.Visitor=") {
			continue
		}
		u := *ex.Request.URL
		u.RawQuery, u.Fragment = "", ""
		if i := strings.Index(u.Path, "/webtools/"); i >= 0 {
			u.Path = u.Path[:i+1]
		} else {
			u.Path = "/"
		}
		return &u
	}
	main := env.Target.ResolveReference(&url.URL{Path: "/webtools/control/main"})
	ex, err := env.HTTP.Get(ctx, main.String())
	if err != nil || ex.Response.StatusCode != http.StatusOK || !ofbizPage.Match(ex.Body) {
		return nil
	}
	return env.Target.ResolveReference(&url.URL{Path: "/"})
}

func (OFBiz) Run(ctx context.Context, env *engine.Env) error {
	base := ofbizBase(ctx, env)
	if base == nil {
		return nil
	}
	ping := base.ResolveReference(&url.URL{Path: "webtools/control/ping"})
	control, err := env.HTTP.Get(ctx, ping.String())
	if err != nil {
		return nil
	}
	bypass := false
	if !ofbizPong.Match(control.Body) { // ping needs a login here (as it does since 17.12.04)
		withBypass := *ping
		withBypass.RawQuery = ofbizBypass
		if ex, err := env.HTTP.Get(ctx, withBypass.String()); err == nil && ex.Response.StatusCode == http.StatusOK && ofbizPong.Match(ex.Body) {
			bypass = true
			ev := ex.Evidence()
			ev.Payload = ofbizBypass
			ev.Highlight = "PONG"
			ev.Data = map[string]string{"control": "without the parameters, " + ping.Path + " answered the login page"}
			env.Emit(finding.Finding{RuleID: ruleOFBizBypass, Confidence: finding.ConfidenceCertain,
				Location: finding.Location{URL: withBypass.String(), Method: http.MethodGet, Parameter: "requirePasswordChange", ParameterIn: string(inject.LocQuery)},
				Evidence: ev})
		}
	}

	// XML-RPC: without credentials, then through the bypass (with ";/",
	// which the request map needs for it).
	xmlrpc := base.ResolveReference(&url.URL{Path: "webtools/control/xmlrpc"})
	if ofbizXMLRPC(ctx, env, xmlrpc.String(), ruleOFBizXMLRPC) || !bypass {
		return nil
	}
	through := *xmlrpc
	through.Path += ";/"
	through.RawQuery = ofbizBypass
	ofbizXMLRPC(ctx, env, through.String(), ruleOFBizXMLRPCAuth)
	return nil
}

// ofbizCall is an XML-RPC call whose one parameter is a serialized object.
func ofbizCall(obj []byte) []byte {
	return []byte(`<?xml version="1.0"?><methodCall><methodName>yawastProbe</methodName><params><param><value><struct>` +
		`<member><name>yawast</name><value><serializable xmlns="http://ws.apache.org/xmlrpc/namespaces/extensions">` +
		base64.StdEncoding.EncodeToString(obj) + `</serializable></value></member></struct></value></param></params></methodCall>`)
}

func ofbizPost(ctx context.Context, env *engine.Env, endpoint string, obj []byte) *httpx.Exchange {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(ofbizCall(obj)))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "text/xml")
	ex, err := env.HTTP.Do(req)
	if err != nil {
		return nil
	}
	return ex
}

// ofbizXMLRPC reports XML-RPC at endpoint taking serialized objects:
// certain from a URLDNS lookup (with --oob), firm from an XML-RPC answer
// to a harmless object. It returns whether XML-RPC answered.
func ofbizXMLRPC(ctx context.Context, env *engine.Env, endpoint, rule string) bool {
	ex := ofbizPost(ctx, env, endpoint, javaser.Integer)
	if ex == nil || !bytes.Contains(ex.Body, []byte("<methodResponse")) {
		return false
	}
	loc := finding.Location{URL: endpoint, Method: http.MethodPost, Parameter: "serializable", ParameterIn: "body"}
	if env.Settings.OOB != nil {
		sent := &inject.OOBProbe{}
		var payload string
		host, ok := env.OOBHost(func(is []oob.Interaction) (finding.Finding, bool) {
			return finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain, Location: loc,
				Evidence: inject.OOBEvidence(sent, payload, is, map[string]string{
					"object": "URLDNS (java.util.HashMap holding a java.net.URL): deserializing it looks the host up",
				})}, true
		})
		if ok {
			payload = "URLDNS http://" + host
			sent.Sent(ofbizPost(ctx, env, endpoint, javaser.URLDNS(host)))
			return true // the lookup reports it
		}
	}
	ev := ex.Evidence()
	ev.Payload = base64.StdEncoding.EncodeToString(javaser.Integer)
	ev.Highlight = "<methodResponse"
	ev.Data = map[string]string{
		"object": "java.lang.Integer (10), serialized",
		"shown":  "XML-RPC answered a call carrying a serialized object; every OFBiz release with XML-RPC deserializes them",
		"note":   "--oob confirms it, with a URLDNS object the server must deserialize to look up",
	}
	env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceFirm, Location: loc, Evidence: ev})
	return true
}
