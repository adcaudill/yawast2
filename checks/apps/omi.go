package apps

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"regexp"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(OMI{}) }

const ruleOMIAuth = "app.omi.cve-2021-38647"

// omiEnumerate is a WS-Management request enumerating OMI's own
// OMI_Identify class (in root/omi), sent without an Authorization header.
const omiEnumerate = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" ` +
	`xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" ` +
	`xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration"><s:Header><a:To>HTTP://localhost:5985/wsman/</a:To>` +
	`<w:ResourceURI s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wscim/1/cim-schema/2/OMI_Identify</w:ResourceURI>` +
	`<a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>` +
	`<a:Action>http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate</a:Action>` +
	`<w:MaxEnvelopeSize s:mustUnderstand="true">102400</w:MaxEnvelopeSize>` +
	`<a:MessageID>uuid:00B60932-CC01-0005-0000-000000010000</a:MessageID><w:OperationTimeout>PT60S</w:OperationTimeout>` +
	`<w:SelectorSet><w:Selector Name="__cimnamespace">root/omi</w:Selector></w:SelectorSet></s:Header>` +
	`<s:Body><n:Enumerate><w:OptimizeEnumeration/><w:MaxElements>32000</w:MaxElements></n:Enumerate></s:Body></s:Envelope>`

var omiVersion = regexp.MustCompile(`<p:ProductVersionString>([^<]+)`)

// OMI checks Microsoft's Open Management Infrastructure (the WS-Management
// service of Azure's Linux agents, on 5985 and 5986) for CVE-2021-38647,
// OMIGOD (before 1.6.8-1): a request without an Authorization header is
// handled, as root, where it should be refused, so anyone runs commands on
// the server through the providers installed with it (SCX's
// ExecuteShellCommand). Exploited widely.
//
// It posts /wsman an enumeration of OMI's own OMI_Identify class without an
// Authorization header: OMI's identity (product and version) answered is
// the finding. A read; no provider is called. 1.6.8-1 closes the
// connection.
type OMI struct{}

func (OMI) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.omi",
		Name: "Microsoft OMI unauthenticated requests (CVE-2021-38647, OMIGOD)",
		Description: "Posts /wsman a WS-Management enumeration of OMI_Identify without an Authorization header: OMI's identity " +
			"answered means it runs anyone's requests as root. A read.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "omi", "azure", "rce", "auth"},
		Rules:         []string{ruleOMIAuth},
	}
}

func (OMI) Run(ctx context.Context, env *engine.Env) error {
	endpoint := env.Target.ResolveReference(&url.URL{Path: "/wsman"}).String()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader([]byte(omiEnumerate)))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")
	ex, err := env.HTTP.Do(req)
	if err != nil || ex.Response.StatusCode != http.StatusOK || !bytes.Contains(ex.Body, []byte("<p:ProductName>OMI<")) {
		return nil
	}
	version := ""
	if m := omiVersion.FindSubmatch(ex.Body); m != nil {
		version = string(m[1])
	}
	ev := ex.Evidence()
	ev.Payload = "an Enumerate of OMI_Identify (root/omi), without an Authorization header"
	ev.Highlight = "<p:ProductName>OMI<"
	ev.Data = map[string]string{"version": version, "shown": "OMI answered a WS-Management enumeration sent without an " +
		"Authorization header with its own identity: it handles anyone's requests, as root"}
	env.Emit(finding.Finding{RuleID: ruleOMIAuth, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: endpoint, Method: http.MethodPost}, Evidence: ev})
	return nil
}
