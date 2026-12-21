package apps

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strconv"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(ManageEngineSDP{}) }

const (
	ruleSDPImportTechnicians = "app.manageengine-sdp.cve-2021-44077"
	ruleSDPRestBypass        = "app.manageengine-sdp.cve-2021-37415"
	ruleSDPFileUpload        = "app.manageengine-sdp.cve-2019-8394"
)

// sdpBuild is the build ServiceDesk Plus stamps on its pages' styles and
// scripts (/style/select2.css?11305).
var sdpBuild = regexp.MustCompile(`\.(?:css|js)\?(\d{5})["']`)

// ManageEngineSDP checks Zoho ManageEngine ServiceDesk Plus for flaws
// exploited widely (CISA KEV), from the build its login page stamps on its
// assets (firm; each proof uploads a file or runs code):
//
//   - CVE-2021-44077 (before build 11306): /RestAPI/ImportTechnicians
//     takes an upload without authentication, and the uploaded file runs.
//   - CVE-2021-37415 (before 11302): a few REST API URLs skip
//     authentication.
//   - CVE-2019-8394 (before 10.0 build 10012): a guest uploads any file.
//
// Validated on builds 11305 and 11306 in test/labs/manageengine-sdp (built
// from ManageEngine's public archive).
type ManageEngineSDP struct{}

func (ManageEngineSDP) Meta() engine.Meta {
	return engine.Meta{
		ID:            "apps.manageengine-sdp",
		Name:          "ManageEngine ServiceDesk Plus upload and authentication flaws (CVE-2021-44077, CVE-2021-37415, CVE-2019-8394)",
		Description:   "On ServiceDesk Plus, reports three exploited flaws from the build its login page stamps on its assets.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "manageengine", "java"},
		Rules:         []string{ruleSDPImportTechnicians, ruleSDPRestBypass, ruleSDPFileUpload},
	}
}

func (ManageEngineSDP) Run(ctx context.Context, env *engine.Env) error {
	ex, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/"}).String())
	if err != nil || !bytes.Contains(ex.Body, []byte("<title>ManageEngine ServiceDesk Plus")) {
		return nil
	}
	m := sdpBuild.FindSubmatch(ex.Body)
	if m == nil {
		return nil
	}
	build, err := strconv.Atoi(string(m[1]))
	if err != nil {
		return nil
	}
	for _, c := range []struct {
		rule, shown string
		fixed       int
	}{
		{ruleSDPImportTechnicians, "/RestAPI/ImportTechnicians takes an upload without authentication, and the file runs " +
			"(not tried: the proof uploads it)", 11306},
		{ruleSDPRestBypass, "a few REST API URLs skip authentication (not tried)", 11302},
		{ruleSDPFileUpload, "a guest uploads any file (not tried: the proof uploads it)", 10012},
	} {
		if build >= c.fixed {
			continue
		}
		evd := ex.Evidence()
		evd.Highlight = string(m[0])
		evd.Data = map[string]string{"build": string(m[1]), "fixed": "build " + strconv.Itoa(c.fixed),
			"shown": "ServiceDesk Plus build " + string(m[1]) + ": " + c.shown}
		env.Emit(finding.Finding{RuleID: c.rule, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: ex.Request.URL.String(), Method: http.MethodGet}, Evidence: evd})
	}
	return nil
}
