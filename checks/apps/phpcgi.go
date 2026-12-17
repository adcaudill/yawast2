package apps

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(PHPCGI{}) }

const (
	rulePHPCGIArgs = "app.php.cve-2012-1823"
	maxPHPCGIPages = 4
)

// phpHighlighted is PHP's highlighted source (php -s, highlight_file):
// the code element and its opening tag, escaped.
var phpHighlighted = regexp.MustCompile(`<code><span style="color: #[0-9A-Fa-f]{6}">\s*<span style="color: #[0-9A-Fa-f]{6}">&lt;\?(php|=)`)

// PHPCGI checks PHP run as CGI for CVE-2012-1823 (before 5.3.12 and
// 5.4.2): a query string without "=" is passed to php-cgi as its command
// line, so ?-s shows the script's source, and -d options (auto_prepend_file
// and allow_url_include) run code. It asks for the site's .php pages (a
// few) with ?-s: the page's source, highlighted, where the page itself
// doesn't show it, is reported. It reads; nothing runs. Validated on
// PHP 5.4.1 as CGI and PHP 7.4 under mod_php in test/labs/php-cgi.
type PHPCGI struct{}

func (PHPCGI) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.php-cgi",
		Name: "PHP-CGI query string arguments (CVE-2012-1823)",
		Description: "On PHP sites, asks for .php pages with the query string -s, which PHP run as CGI before " +
			"5.3.12 and 5.4.2 takes as its command line: the page's own source, highlighted, means it did. Reads only.",
		Phase:    engine.PhaseActive,
		Requires: []engine.Requirement{stack.Needs(stack.Language, "php")},
		// 5.3.12 and 5.4.2 fixed it.
		Affects:       []engine.Affected{{Product: "php", Versions: []string{"<5.3.12", "5.4.0 - 5.4.1"}}},
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "php", "rce", "disclosure"},
		Rules:         []string{rulePHPCGIArgs},
	}
}

func (PHPCGI) Run(ctx context.Context, env *engine.Env) error {
	var targets []*url.URL
	seen := map[string]bool{}
	for _, ex := range pages(env) {
		u := ex.Request.URL
		if len(targets) >= maxPHPCGIPages || seen[u.Path] || ex.Response.StatusCode != http.StatusOK ||
			!strings.HasSuffix(strings.ToLower(u.Path), ".php") || phpHighlighted.Match(ex.Body) {
			continue
		}
		seen[u.Path] = true
		c := *u
		c.RawQuery, c.Fragment = "", ""
		targets = append(targets, &c)
	}
	if t := env.Target; len(targets) == 0 && strings.HasSuffix(strings.ToLower(t.Path), ".php") {
		targets = append(targets, t)
	}
	for _, u := range targets {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		probe := *u
		probe.RawQuery = "-s"
		ex, err := env.HTTP.Get(ctx, probe.String())
		if err != nil || !phpHighlighted.Match(ex.Body) {
			continue
		}
		// The page itself, as it is, isn't its source.
		if plain, err := env.HTTP.Get(ctx, u.String()); err != nil || phpHighlighted.Match(plain.Body) || bytes.Equal(plain.Body, ex.Body) {
			continue
		}
		ev := ex.Evidence()
		ev.Payload = "?-s"
		ev.Highlight = phpHighlighted.FindString(string(ex.Body))
		ev.Data = map[string]string{"shown": "with the query string -s, the page answered with its own PHP source, highlighted (php-cgi's -s option)"}
		env.Emit(finding.Finding{RuleID: rulePHPCGIArgs, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: probe.String(), Method: http.MethodGet, Parameter: "-s", ParameterIn: "query"},
			Evidence: ev})
		return nil
	}
	return nil
}
