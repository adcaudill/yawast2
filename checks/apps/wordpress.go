package apps

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/software"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(WordPress{}) }

const (
	ruleWPUsers = "app.wordpress.user-enum"
	ruleWPPath  = "app.wordpress.path-disclosure"
)

// wpPluginFiles fail with a PHP fatal error when requested directly,
// disclosing the install path when errors are displayed. From yawast-ng's
// review of plugins with at least a million installations.
var wpPluginFiles = []string{
	"wp-content/plugins/hello.php",
	"wp-content/plugins/akismet/akismet.php",
	"wp-content/plugins/contact-form-7/includes/capabilities.php",
	"wp-content/plugins/wordpress-seo/admin/views/partial-alerts-errors.php",
	"wp-content/plugins/jetpack/load-jetpack.php",
	"wp-content/plugins/jetpack/uninstall.php",
	"wp-content/plugins/duplicate-post/duplicate-post-admin.php",
	"wp-content/plugins/wpforms-lite/includes/admin/class-welcome.php",
	"wp-content/plugins/wp-google-maps/base/includes/welcome.php",
	"wp-content/plugins/wp-super-cache/wp-cache.php",
	"wp-content/plugins/mailchimp-for-wp/integrations/wpforms/bootstrap.php",
	"wp-content/plugins/mailchimp-for-wp/integrations/bootstrap.php",
	"wp-content/plugins/regenerate-thumbnails/regenerate-thumbnails.php",
	"wp-content/plugins/advanced-custom-fields/includes/deprecated.php",
	"wp-content/plugins/redirection/redirection.php",
	"wp-content/plugins/wpforms-lite/includes/admin/importers/class-ninja-forms.php",
	"wp-content/plugins/ninja-forms/includes/deprecated.php",
	"wp-content/plugins/so-widgets-bundle/so-widgets-bundle.php",
	"wp-content/plugins/wp-fastest-cache/templates/preload.php",
	"wp-content/plugins/duplicate-page/duplicatepage.php",
	"wp-content/plugins/better-wp-security/better-wp-security.php",
	"wp-content/plugins/all-in-one-wp-security-and-firewall/other-includes/wp-security-unlock-request.php",
	"wp-content/plugins/related-posts/views/settings.php",
	"wp-content/plugins/wpcontentguard/views/settings.php",
	"wp-content/plugins/simple-social-icons/simple-social-icons.php",
}

var (
	wpFatal     = regexp.MustCompile(`<b>Fatal error</b>:`)
	wpPath      = regexp.MustCompile(`<b>((?:/|[A-Za-z]:\\)[^<]*?\.php)</b>`)
	wpGenerator = regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']WordPress`)
)

// WordPress checks WordPress sites for user enumeration through the REST
// API and for plugin files that disclose the install path. It finds the
// WordPress base URL (which may be a subdirectory) from wp-content and
// wp-includes links, and runs only when pages show WordPress.
type WordPress struct{}

func (WordPress) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.wordpress",
		Name: "WordPress",
		Description: "On WordPress sites, checks whether the REST API lists users and whether plugin files " +
			"disclose the install path.",
		Phase:         engine.PhaseActive,
		Requires:      []engine.Requirement{stack.Needs(stack.Language, "php")},
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "wordpress"},
		Rules:         []string{ruleWPUsers, ruleWPPath},
	}
}

// wordpressBase returns the WordPress root (ending in "/"), or nil if the
// pages do not show WordPress.
func wordpressBase(env *engine.Env) *url.URL {
	found := false
	for _, page := range pages(env) {
		if !isHTML(page) {
			continue
		}
		for _, r := range htmlx.Resources(page.Request.URL, page.Body) {
			if !sameOrigin(env.Target, r.URL) {
				continue
			}
			for _, marker := range []string{"/wp-content/", "/wp-includes/"} {
				if i := strings.Index(r.URL.Path, marker); i >= 0 {
					return &url.URL{Scheme: r.URL.Scheme, Host: r.URL.Host, Path: r.URL.Path[:i+1]}
				}
			}
		}
		if wpGenerator.Match(page.Body) {
			found = true
		}
	}
	if found {
		return &url.URL{Scheme: env.Target.Scheme, Host: env.Target.Host, Path: "/"}
	}
	return nil
}

func (WordPress) Run(ctx context.Context, env *engine.Env) error {
	base := wordpressBase(env)
	if base == nil {
		return nil
	}
	checkUsers(ctx, env, base)
	// The sign-in page loads core styles with the version as a cache
	// buster: it gives the version when the generator tag and readme.html
	// are gone, as yawast-ng read it. software.versions judges it.
	if ex, err := env.HTTP.Get(ctx, base.ResolveReference(&url.URL{Path: "wp-login.php"}).String()); err == nil &&
		ex.Response.StatusCode == http.StatusOK && software.WPLoginVersion(ex.Body) != "" {
		engine.Append(env.KB, facts.Pages, ex)
	}
	for _, f := range wpPluginFiles {
		if err := ctx.Err(); err != nil {
			return err
		}
		ex, err := env.HTTP.Get(ctx, base.ResolveReference(&url.URL{Path: f}).String())
		if err != nil || (ex.Response.StatusCode >= 300 && ex.Response.StatusCode < 500) {
			continue
		}
		if !wpFatal.Match(ex.Body) {
			continue
		}
		if m := wpPath.FindSubmatch(ex.Body); m != nil {
			emit(env, ruleWPPath, ex, finding.ConfidenceCertain, string(m[1]), map[string]string{"path": string(m[1])})
		}
	}
	return nil
}

type wpUser struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
	Slug string `json:"slug"`
}

// checkUsers requests the REST API's user list, at /wp-json/ and, for sites
// without pretty permalinks, ?rest_route=.
func checkUsers(ctx context.Context, env *engine.Env, base *url.URL) {
	for _, u := range []*url.URL{
		base.ResolveReference(&url.URL{Path: "wp-json/wp/v2/users"}),
		base.ResolveReference(&url.URL{RawQuery: "rest_route=/wp/v2/users"}),
	} {
		ex, err := env.HTTP.Get(ctx, u.String())
		if err != nil || ex.Response.StatusCode != http.StatusOK {
			continue
		}
		users := parseUsers(ex)
		if len(users) == 0 {
			continue
		}
		list := make([]string, len(users))
		for i, usr := range users {
			list[i] = fmt.Sprintf("%d:%s (%s)", usr.ID, usr.Slug, usr.Name)
		}
		emit(env, ruleWPUsers, ex, finding.ConfidenceCertain, users[0].Slug,
			map[string]string{"users": strings.Join(list, ", "), "count": strconv.Itoa(len(users))})
		return
	}
}

func parseUsers(ex *httpx.Exchange) []wpUser {
	var users []wpUser
	if err := json.Unmarshal(ex.Body, &users); err != nil {
		return nil
	}
	var out []wpUser
	for _, u := range users {
		if u.Slug != "" {
			out = append(out, u)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
