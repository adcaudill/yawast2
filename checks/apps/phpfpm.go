package apps

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(PHPFPM{}) }

const rulePHPFPM = "app.php-fpm.cve-2019-11043"

// The detection step of the public PoC (github.com/neex/phuip-fpizdam): a
// PATH_INFO with an encoded newline defeats nginx's fastcgi_split_path_info,
// and at certain query string lengths PHP-FPM writes outside a buffer and
// the worker crashes, so nginx answers 502.
const (
	fpmMinQSL   = 1500
	fpmMaxQSL   = 1950
	fpmQSLStep  = 5
	fpmTargets  = 3
	fpmPathInfo = "/PHP%0Ayawast.php"
	fpmControl  = "/PHP_yawast.php" // the same length without the newline
)

// PHPFPM checks nginx + PHP-FPM sites for CVE-2019-11043. Detection crashes
// PHP-FPM worker processes (the signal is a 502); FPM restarts them, but a
// request a crashed worker was serving fails. So the check is opt-in
// (--enable apps.php-fpm) and intrusive, runs only when pages show both
// nginx and PHP, tests at most three PHP pages, and stops at the first
// confirmed result. It never sends the PoC's exploit step, which changes
// PHP settings in the workers. The affected PHP lines (7.1-7.3) are end of
// life, so software.versions already reports such servers when PHP shows
// its version.
type PHPFPM struct{}

func (PHPFPM) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.php-fpm",
		Name: "PHP-FPM remote code execution (CVE-2019-11043)",
		Description: "On nginx + PHP sites, sends the public PoC's detection requests (newline in PATH_INFO, " +
			"query strings of 1500-1950 bytes), which crash vulnerable PHP-FPM workers. Off by default.",
		Phase:    engine.PhaseActive,
		Requires: []engine.Requirement{stack.Shows(stack.Language, "php"), stack.Shows(stack.Server, "nginx")},
		// 7.1 before 7.1.33, 7.2 before 7.2.24, 7.3 before 7.3.11; older lines
		// aren't ruled out.
		Affects:       []engine.Affected{{Product: "php", Versions: []string{"<7.1.33", "7.2 - 7.2.23", "7.3 - 7.3.10"}}},
		Intrusiveness: engine.Intrusive,
		OptIn:         true,
		Tags:          []string{"apps", "php", "rce"},
		Rules:         []string{rulePHPFPM},
	}
}

// fpmTargetPages returns PHP pages to test: the configured page
// (--php-page), crawled .php pages, then index.php in crawled directories
// (front controllers behind clean URLs). Without a configured page, nil
// unless the site shows nginx and PHP.
func fpmTargetPages(env *engine.Env) []*url.URL {
	nginx, php := false, false
	var out []*url.URL
	seen := map[string]bool{}
	add := func(p string) {
		if !seen[p] && len(out) < fpmTargets {
			seen[p] = true
			out = append(out, &url.URL{Scheme: env.Target.Scheme, Host: env.Target.Host, Path: p})
		}
	}
	configured := false
	if cp := env.Settings.PHPPage; cp != "" {
		if u, err := env.Target.Parse(cp); err == nil && strings.EqualFold(u.Host, env.Target.Host) {
			add(u.Path)
			configured = true
		}
	}
	var dirs []string
	for _, ex := range pages(env) {
		h := ex.Response.Header
		nginx = nginx || strings.HasPrefix(strings.ToLower(h.Get("Server")), "nginx")
		php = php || strings.Contains(h.Get("X-Powered-By"), "PHP")
		p := ex.Request.URL.Path
		switch {
		case strings.HasSuffix(strings.ToLower(p), ".php"):
			php = true
			if ex.Response.StatusCode == http.StatusOK {
				add(p)
			}
		case strings.HasSuffix(p, "/") && ex.Response.StatusCode == http.StatusOK:
			dirs = append(dirs, p+"index.php")
		}
	}
	if !configured && (!nginx || !php) {
		return nil
	}
	if !seen["/index.php"] && !slices.Contains(dirs, "/index.php") {
		dirs = append([]string{"/index.php"}, dirs...)
	}
	for _, d := range dirs {
		add(d)
	}
	return out
}

// fpmRequest requests page with the given PATH_INFO suffix and a query
// string of qsl bytes.
func fpmRequest(ctx context.Context, env *engine.Env, page *url.URL, suffix string, qsl int) (*httpx.Exchange, error) {
	u := *page
	u.RawPath = u.EscapedPath() + suffix
	u.Path, _ = url.PathUnescape(u.RawPath)
	u.RawQuery = strings.Repeat("Q", qsl)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	return env.HTTP.Do(req)
}

func (PHPFPM) Run(ctx context.Context, env *engine.Env) error {
	for _, page := range fpmTargetPages(env) {
		base, err := fpmRequest(ctx, env, page, fpmPathInfo, fpmMinQSL)
		if err != nil || base.Response.StatusCode == http.StatusBadGateway {
			continue // unreachable, or failing already: nothing to compare
		}
		for qsl := fpmMinQSL + fpmQSLStep; qsl < fpmMaxQSL; qsl += fpmQSLStep {
			if err := ctx.Err(); err != nil {
				return err
			}
			ex, err := fpmRequest(ctx, env, page, fpmPathInfo, qsl)
			if err != nil || ex.Response.StatusCode != http.StatusBadGateway {
				continue
			}
			// Confirm: the crash repeats at this length, and the same
			// request without the newline does not crash (not just load).
			again, err := fpmRequest(ctx, env, page, fpmPathInfo, qsl)
			if err != nil || again.Response.StatusCode != http.StatusBadGateway {
				continue
			}
			control, err := fpmRequest(ctx, env, page, fpmControl, qsl)
			if err != nil || control.Response.StatusCode == http.StatusBadGateway {
				continue
			}
			ev := ex.Evidence()
			ev.Payload = fpmPathInfo + "?" + "Q*" + strconv.Itoa(qsl)
			ev.Data = map[string]string{"qsl": strconv.Itoa(qsl), "base_status": strconv.Itoa(base.Response.StatusCode),
				"control_status": strconv.Itoa(control.Response.StatusCode)}
			env.Emit(finding.Finding{
				RuleID:     rulePHPFPM,
				Confidence: finding.ConfidenceFirm,
				Location:   finding.Location{URL: page.String(), Method: http.MethodGet},
				Evidence:   ev,
			})
			return nil
		}
	}
	return nil
}
