package apps

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(IcingaWeb{}) }

const ruleIcingaWebFile = "app.icingaweb2.cve-2022-24716"

// icingaThirdparty is the library route whose files are any on the
// server: a path after it is read from the root.
const icingaThirdparty = "lib/icinga/icinga-php-thirdparty/etc/passwd"

// IcingaWeb checks Icinga Web 2 for CVE-2022-24716 (before 2.8.6, 2.9.6
// and 2.10): its route for a library's static files (/lib/<library>/...)
// serves any file the web server can read, without signing in, for the
// icinga-php-thirdparty library, whose files are looked up from the
// filesystem's root.
//
// On Icinga Web 2 (its sign-in page), it asks
// <base>lib/icinga/icinga-php-thirdparty/etc/passwd: /etc/passwd's root
// line served is the finding. GET requests only.
type IcingaWeb struct{}

func (IcingaWeb) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.icingaweb2",
		Name: "Icinga Web 2 file read (CVE-2022-24716)",
		Description: "On Icinga Web 2, asks its library route for /etc/passwd " +
			"(lib/icinga/icinga-php-thirdparty/etc/passwd): the file served means anyone reads the server's files. GET requests only.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "icinga", "php", "path-traversal"},
		Rules:         []string{ruleIcingaWebFile},
	}
}

func (IcingaWeb) Run(ctx context.Context, env *engine.Env) error {
	var bases []string
	for _, ex := range pages(env) {
		body := string(ex.Body)
		if !strings.Contains(body, "Icinga Web 2") && !strings.Contains(body, "icinga.min.css") {
			continue
		}
		// The base is where the sign-in page is: <base>authentication/login.
		p := ex.Request.URL.Path
		if i := strings.Index(p, "authentication/"); i >= 0 {
			p = p[:i]
		} else {
			p = p[:strings.LastIndexByte(p, '/')+1]
		}
		if !contains(bases, p) {
			bases = append(bases, p)
		}
	}
	for _, base := range bases {
		probe := env.Target.ResolveReference(&url.URL{Path: base + icingaThirdparty}).String()
		ex, err := env.HTTP.Get(ctx, probe)
		if err != nil || ex.Response.StatusCode != http.StatusOK {
			continue
		}
		m := passwdLine.Find(ex.Body)
		if m == nil {
			continue
		}
		ev := ex.Evidence()
		ev.Payload = base + icingaThirdparty
		ev.Highlight = string(m)
		ev.Data = map[string]string{"shown": "the library route served /etc/passwd as icinga-php-thirdparty's file, without signing in"}
		env.Emit(finding.Finding{RuleID: ruleIcingaWebFile, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: probe, Method: http.MethodGet}, Evidence: ev})
		return nil
	}
	return nil
}
