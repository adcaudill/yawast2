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

func init() { engine.Register(GLPI{}) }

const ruleGLPIHtmlawed = "app.glpi.cve-2022-35914"

// htmlawedTest is the test page htmLawed's package ships, which GLPI
// before 10.0.3 left in its vendor directory.
const htmlawedTest = "vendor/htmlawed/htmlawed/htmLawedTest.php"

var htmlawedToken = regexp.MustCompile(`name="token" id="token" value="([0-9a-f]{32})"`)

// GLPI checks for CVE-2022-35914 (GLPI before 10.0.3, and anything else
// serving htmLawed's test page): the page calls the function named in
// its hook option (hhook) on the text, for anyone, so exec runs commands.
//
// It asks GLPI's (or the site root's) copy of the page for its token and
// session, then has it filter text holding "%%" with sprintf as the hook,
// and again with no hook: the text with one "%" only in the first means
// the page called the function it was given. sprintf only formats; no
// command runs. GLPI 10.0.3 removed the page.
type GLPI struct{}

func (GLPI) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.glpi",
		Name: "GLPI htmLawed test page function call (CVE-2022-35914)",
		Description: "Asks htmLawed's test page (GLPI's vendor/htmlawed) to filter text with sprintf as its hook, and " +
			"without: the text formatted only with the hook means anyone calls any PHP function (exec: commands).",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "glpi", "php", "rce"},
		Rules:         []string{ruleGLPIHtmlawed},
	}
}

func (GLPI) Run(ctx context.Context, env *engine.Env) error {
	bases := []string{"/", "/glpi/"}
	if p := env.Target.Path; p != "" && p != "/" && strings.HasSuffix(p, "/") {
		bases = append([]string{p}, bases...)
	}
	for _, base := range bases {
		if err := ctx.Err(); err != nil {
			return err
		}
		page := env.Target.ResolveReference(&url.URL{Path: base + htmlawedTest}).String()
		if f := htmlawedHook(ctx, env, page); f != nil {
			env.Emit(*f)
			return nil
		}
	}
	return nil
}

// htmlawedSession asks the page for a token and its session cookie.
func htmlawedSession(ctx context.Context, env *engine.Env, page string) (token, sid string) {
	ex, err := env.HTTP.Get(ctx, page)
	if err != nil || ex.Response.StatusCode != http.StatusOK || !strings.Contains(string(ex.Body), "htmLawed") {
		return "", ""
	}
	m := htmlawedToken.FindSubmatch(ex.Body)
	if m == nil {
		return "", ""
	}
	// The page starts a session, then regenerates its ID: the last sid set
	// is the session's.
	for _, c := range ex.Response.Cookies() {
		if c.Name == "sid" {
			sid = c.Value
		}
	}
	if sid == "" {
		return "", ""
	}
	return string(m[1]), sid
}

// htmlawedFilter has the page filter text with hook ("nil" for none), in
// a session of its own.
func htmlawedFilter(ctx context.Context, env *engine.Env, page, text, hook string) *httpx.Exchange {
	token, sid := htmlawedSession(ctx, env, page)
	if token == "" {
		return nil
	}
	form := url.Values{"token": {token}, "sid": {sid}, "text": {text}, "hhook": {hook}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, page, strings.NewReader(form.Encode()))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", "sid="+sid)
	ex, err := env.HTTP.Do(req)
	if err != nil || ex.Response.StatusCode != http.StatusOK {
		return nil
	}
	return ex
}

func htmlawedHook(ctx context.Context, env *engine.Env, page string) *finding.Finding {
	mark := "yw" + strings.ToLower(inject.Letters(8))
	text := mark + "%%" + mark
	formatted := mark + "%" + mark
	ctl := htmlawedFilter(ctx, env, page, text, "nil")
	if ctl == nil || strings.Contains(string(ctl.Body), formatted) || !strings.Contains(string(ctl.Body), text) {
		return nil // the control must echo the text, unformatted
	}
	ex := htmlawedFilter(ctx, env, page, text, "sprintf")
	if ex == nil || !strings.Contains(string(ex.Body), formatted) {
		return nil
	}
	ev := ex.Evidence()
	ev.Payload = "hhook=sprintf&text=" + text
	ev.Highlight = formatted
	ev.Related = append(ev.Related, ctl.Exchange("Without a hook: the text as given"))
	ev.Data = map[string]string{"shown": "htmLawed's test page called sprintf, the hook it was given, on the text: " +
		text + " came back as " + formatted + " (and unchanged without the hook)"}
	return &finding.Finding{RuleID: ruleGLPIHtmlawed, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: page, Method: http.MethodPost, Parameter: "hhook", ParameterIn: "body"}, Evidence: ev}
}
