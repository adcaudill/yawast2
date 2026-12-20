package apps

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(MirthConnect{}) }

const ruleMirthXStream = "app.mirth.cve-2023-43208"

var mirthVersion = regexp.MustCompile(`^\d+\.\d+\.\d+(\.\d+)?$`)

// MirthConnect checks NextGen Mirth Connect for CVE-2023-43208 (before
// 4.4.1; CVE-2023-37679's fix bypassed): its API deserializes a request's
// XML body with XStream before it asks for a login, and the denylist
// 4.4.0 applies lets commons-collections' transformers through, so anyone
// runs code on the server. Exploited in the wild; healthcare integration
// engines.
//
// It reads the version from /api/server/version (which Mirth answers
// without a login, given X-Requested-With: OpenAPI), then posts /api/users
// two bodies: commons-collections4's ConstantTransformer, inert by itself
// (it holds a string), and a class that doesn't exist. The transformer
// parsed (the login asked for, 401) where the missing class fails (500) is
// the finding: XStream builds the gadget chains' classes for anyone. 4.4.1
// refuses the transformer as it does the missing class.
type MirthConnect struct{}

func (MirthConnect) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.mirth-connect",
		Name: "Mirth Connect XStream deserialization (CVE-2023-43208)",
		Description: "On Mirth Connect, posts /api/users an inert commons-collections transformer and a missing class: the " +
			"transformer parsed before the login check, where the missing class fails, means anyone runs code through XStream.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "mirth", "java", "deserialization", "rce"},
		Rules:         []string{ruleMirthXStream},
	}
}

func (MirthConnect) Run(ctx context.Context, env *engine.Env) error {
	api := func(method, path, body string) (int, string, *httpx.Exchange) {
		u := env.Target.ResolveReference(&url.URL{Path: path}).String()
		req, err := http.NewRequestWithContext(ctx, method, u, strings.NewReader(body))
		if err != nil {
			return 0, "", nil
		}
		req.Header.Set("X-Requested-With", "OpenAPI")
		if body != "" {
			req.Header.Set("Content-Type", "application/xml")
		}
		ex, err := env.HTTP.Do(req)
		if err != nil {
			return 0, "", nil
		}
		return ex.Response.StatusCode, strings.TrimSpace(string(ex.Body)), ex
	}
	status, version, _ := api(http.MethodGet, "/api/server/version", "")
	if status != http.StatusOK || !mirthVersion.MatchString(version) {
		return nil
	}
	missing := "<com.yawast.Missing" + inject.Token(8) + "/>"
	gadget := "<org.apache.commons.collections4.functors.ConstantTransformer><iConstant class=\"string\">yawast</iConstant>" +
		"</org.apache.commons.collections4.functors.ConstantTransformer>"
	if s, _, _ := api(http.MethodPost, "/api/users", missing); s != http.StatusInternalServerError {
		return nil // a missing class doesn't fail: the body isn't parsed as XStream
	}
	s, _, ex := api(http.MethodPost, "/api/users", gadget)
	if s != http.StatusUnauthorized {
		return nil
	}
	endpoint := env.Target.ResolveReference(&url.URL{Path: "/api/users"}).String()
	ev := ex.Evidence()
	ev.Payload = gadget
	ev.Data = map[string]string{"version": version, "control": missing + " answered 500",
		"shown": "XStream built commons-collections4's ConstantTransformer from the body before the login check (401), where " +
			"a missing class failed (500): the classes of the gadget chains deserialize for anyone"}
	env.Emit(finding.Finding{RuleID: ruleMirthXStream, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: endpoint, Method: http.MethodPost}, Evidence: ev})
	return nil
}
