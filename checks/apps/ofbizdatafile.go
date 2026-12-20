package apps

import (
	"bytes"
	"context"
	"net/http"
	"net/url"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(OFBizDataFile{}) }

const ruleOFBizDataFile = "app.ofbiz.cve-2024-45195"

// ofbizDataFileTitle is the title of webtools' Work With Data Files page,
// the viewdatafile view.
const ofbizDataFileTitle = "Work With Data Files"

// OFBizDataFile checks Apache OFBiz for CVE-2024-45195 (before 18.12.16):
// views reached after a page that needs no login still render without
// it, the fix for CVE-2024-38856 having only listed the views it knew.
// viewdatafile, reached through forgotPassword, reads a data file from a
// URL and saves it wherever it is told: anyone writes a JSP into a web
// application and runs code.
//
// It asks /webtools/control/forgotPassword/viewdatafile, no parameters,
// and compares with /webtools/control/viewdatafile: the Work With Data
// Files page through forgotPassword, where asked directly it is the login
// page, is the finding (the screen renders, its form held back by the
// screen's own permission check; the view's action, which saves the file,
// runs before it). Nothing is read or written (the view does that only
// with a file and a definition named). 18.12.16 answers "An active login
// is required for view with name [viewdatafile]".
type OFBizDataFile struct{}

func (OFBizDataFile) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.ofbiz-datafile",
		Name: "Apache OFBiz viewdatafile without credentials (CVE-2024-45195)",
		Description: "On Apache OFBiz, asks webtools' viewdatafile through forgotPassword: the Work With Data Files page " +
			"without a login (where asked directly it needs one) means anyone writes files the server runs. Nothing is read or written.",
		Phase:         engine.PhaseActive,
		Requires:      []engine.Requirement{stack.Needs(stack.Language, "java")},
		Affects:       []engine.Affected{{Product: "apache_ofbiz", Versions: []string{"<18.12.16"}}},
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "ofbiz", "java", "rce", "auth"},
		Rules:         []string{ruleOFBizDataFile},
	}
}

func (OFBizDataFile) Run(ctx context.Context, env *engine.Env) error {
	base := ofbizBase(ctx, env)
	if base == nil {
		return nil
	}
	direct, err := env.HTTP.Get(ctx, base.ResolveReference(&url.URL{Path: "webtools/control/viewdatafile"}).String())
	if err != nil || bytes.Contains(direct.Body, []byte(ofbizDataFileTitle)) {
		return nil // the page without a login anyway: not this flaw
	}
	endpoint := base.ResolveReference(&url.URL{Path: "webtools/control/forgotPassword/viewdatafile"}).String()
	ex, err := env.HTTP.Get(ctx, endpoint)
	if err != nil || ex.Response.StatusCode != http.StatusOK || !bytes.Contains(ex.Body, []byte("<title>OFBiz: Web Tools: "+ofbizDataFileTitle)) ||
		bytes.Contains(ex.Body, []byte("An active login is required")) {
		return nil
	}
	ev := ex.Evidence()
	ev.Highlight = ofbizDataFileTitle
	ev.Related = append(ev.Related, direct.Exchange("viewdatafile asked directly: the login page"))
	ev.Data = map[string]string{"shown": "webtools' Work With Data Files page (viewdatafile, which saves a file read from a URL " +
		"wherever it is told) rendered through forgotPassword without a login; asked directly, it is the login page"}
	env.Emit(finding.Finding{RuleID: ruleOFBizDataFile, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: endpoint, Method: http.MethodGet}, Evidence: ev})
	return nil
}
