package apps

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(ManageEngineXMLRPC{}) }

const ruleManageEngineXMLRPC = "app.manageengine.cve-2022-35405"

// manageEngineJunk is a Java serialization stream header followed by bytes
// that aren't an object: deserializing it fails at once, building nothing.
var manageEngineJunk = base64.StdEncoding.EncodeToString(append([]byte{0xac, 0xed, 0x00, 0x05}, []byte("yawastnotanobject")...))

// ManageEngineXMLRPC checks Zoho ManageEngine Password Manager Pro (before
// 12101), PAM360 (before 5510) and Access Manager Plus (before 4303) for
// CVE-2022-35405: /xmlrpc is an Apache XML-RPC server with extensions on,
// without authentication, so a serializable parameter is deserialized:
// anyone runs code (exploited, CISA KEV).
//
// It posts /xmlrpc a call to a method that doesn't exist, with a
// serializable parameter that is a stream header and junk: the fault
// saying the object couldn't be read (invalid type code) shows the bytes
// went to Java deserialization (certain). Nothing is built.
//
// Validated on Password Manager Pro 12100 and 12101 in
// test/labs/manageengine-pmp (built from ManageEngine's public archive).
type ManageEngineXMLRPC struct{}

func (ManageEngineXMLRPC) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.manageengine-xmlrpc",
		Name: "ManageEngine Password Manager Pro, PAM360 and Access Manager Plus XML-RPC deserialization (CVE-2022-35405)",
		Description: "Posts /xmlrpc a serializable parameter that's a Java stream header and junk: a fault saying the " +
			"object couldn't be read shows the server deserializes it, without authentication.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "manageengine", "java", "deserialization", "rce"},
		Rules:         []string{ruleManageEngineXMLRPC},
	}
}

func (ManageEngineXMLRPC) Run(ctx context.Context, env *engine.Env) error {
	endpoint := env.Target.ResolveReference(&url.URL{Path: "/xmlrpc"}).String()
	body := `<?xml version="1.0"?><methodCall xmlns:ex="http://ws.apache.org/xmlrpc/namespaces/extensions">` +
		`<methodName>yawast.probe</methodName><params><param><value><ex:serializable>` + manageEngineJunk +
		`</ex:serializable></value></param></params></methodCall>`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "text/xml")
	ex, err := env.HTTP.Do(req)
	if err != nil || !bytes.Contains(ex.Body, []byte("<fault>")) || !bytes.Contains(ex.Body, []byte("invalid type code")) {
		return nil
	}
	ev := ex.Evidence()
	ev.Payload = body
	ev.Highlight = "invalid type code"
	ev.Data = map[string]string{"shown": "/xmlrpc, without authentication, passed a serializable parameter (a Java stream " +
		"header and junk) to deserialization: its fault says the object couldn't be read (invalid type code). With a " +
		"gadget chain, that runs code; nothing was built here."}
	env.Emit(finding.Finding{RuleID: ruleManageEngineXMLRPC, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: endpoint, Method: http.MethodPost, Parameter: "ex:serializable", ParameterIn: "body"},
		Evidence: ev})
	return nil
}
