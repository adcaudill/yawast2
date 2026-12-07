package apps

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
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

// wpPluginFiles fail with a PHP error when requested directly, disclosing
// the install path when errors are displayed. From yawast-ng's review of
// plugins with at least a million installations, with current files added.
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
	// Files of the same plugins that fail in their current releases, where
	// the files above are gone or now exit quietly (test/labs/wordpress).
	"wp-content/plugins/wordpress-seo/admin/class-yoast-columns.php",
	"wp-content/plugins/duplicate-post/admin-functions.php",
	"wp-content/plugins/wpforms-lite/includes/deprecated.php",
	"wp-content/plugins/wp-google-maps/html/footer.html.php",
	"wp-content/plugins/mailchimp-for-wp/includes/api/class-connection-exception.php",
	"wp-content/plugins/ninja-forms/services/bootstrap.php",
	"wp-content/plugins/all-in-one-wp-security-and-firewall/classes/firewall/libs/wp-security-firewall-config.php",
}

var (
	// wpPHPError is a PHP error naming the file, as PHP shows it with
	// html_errors on ("<b>Fatal error</b>: ... in <b>/path.php</b>") or off
	// (the official Docker image: "Fatal error: ... in /path.php:22"). A
	// warning names the path as well as a fatal error does.
	wpPHPError = regexp.MustCompile(`(?:<b>)?(?:Fatal error|Parse error|Warning|Notice|Deprecated)(?:</b>)?:\s.{0,300}?\sin\s` +
		`(?:<b>)?((?:/|[A-Za-z]:\\)[^<>\n]*?\.php)(?:</b>)?(?::\d+|\s+on\s+line)`)
	wpGenerator = regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']WordPress`)
)

// WordPress checks WordPress sites for user enumeration through the REST
// API and author archives, and for plugin files that disclose the install
// path. It runs in the analysis phase, so the usernames it finds are
// published (facts.Usernames) before auth.user-enum tries login forms. It finds the
// WordPress base URL (which may be a subdirectory) from wp-content and
// wp-includes links, and runs only when pages show WordPress.
type WordPress struct{}

func (WordPress) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.wordpress",
		Name: "WordPress",
		Description: "On WordPress sites, checks whether the REST API or author archives list users and whether " +
			"plugin files disclose the install path.",
		Phase:         engine.PhaseAnalysis,
		Requires:      []engine.Requirement{stack.Needs(stack.Language, "php")},
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "wordpress"},
		Rules:         []string{ruleWPUsers, ruleWPPath},
	}
}

// maxWordPressBases bounds the installs on one origin that are checked.
const maxWordPressBases = 5

// wordpressBases returns every WordPress root the pages show (a site can
// have several installs, at different versions), from their wp-content and
// wp-includes links, in the order found; or the site's root, if only a
// generator tag shows WordPress.
func wordpressBases(env *engine.Env) []*url.URL {
	var out []*url.URL
	seen := map[string]bool{}
	generator := false
	for _, page := range pages(env) {
		if !isHTML(page) {
			continue
		}
		for _, r := range htmlx.Resources(page.Request.URL, page.Body) {
			if !sameOrigin(env.Target, r.URL) {
				continue
			}
			for _, marker := range []string{"/wp-content/", "/wp-includes/"} {
				if i := strings.Index(r.URL.Path, marker); i >= 0 && !seen[r.URL.Path[:i+1]] && len(out) < maxWordPressBases {
					seen[r.URL.Path[:i+1]] = true
					out = append(out, &url.URL{Scheme: r.URL.Scheme, Host: r.URL.Host, Path: r.URL.Path[:i+1]})
				}
			}
		}
		if wpGenerator.Match(page.Body) {
			generator = true
		}
	}
	if len(out) == 0 && generator {
		out = append(out, &url.URL{Scheme: env.Target.Scheme, Host: env.Target.Host, Path: "/"})
	}
	return out
}

func (WordPress) Run(ctx context.Context, env *engine.Env) error {
	// Each install the pages show: one site can have several.
	for _, base := range wordpressBases(env) {
		if err := checkWordPress(ctx, env, base); err != nil {
			return err
		}
	}
	return nil
}

func checkWordPress(ctx context.Context, env *engine.Env, base *url.URL) error {
	users := checkUsers(ctx, env, base)
	users = append(users, checkAuthors(ctx, env, base, users)...)
	if len(users) > 0 {
		engine.Append(env.KB, facts.Usernames, users...)
	}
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
		if m := wpPHPError.FindSubmatch(ex.Body); m != nil {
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
// without pretty permalinks, ?rest_route=, and returns the slugs listed.
func checkUsers(ctx context.Context, env *engine.Env, base *url.URL) []string {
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
		emitUsers(env, ex, users[0].Slug, "REST API", list)
		slugs := make([]string, len(users))
		for i, usr := range users {
			slugs[i] = usr.Slug
		}
		return slugs
	}
	return nil
}

// maxAuthorIDs bounds the author archives requested; misses ends it early.
const (
	maxAuthorIDs = 10
	authorMisses = 3
)

// wpAuthorPath is an author archive's path, where ?author= redirects with
// pretty permalinks.
var wpAuthorPath = regexp.MustCompile(`/author/([^/]+)/?$`)

// wpAuthorClass is the body class an author archive has: "author-<slug>
// author-<id>".
var wpAuthorClass = regexp.MustCompile(`<body[^>]*class="[^"]*\bauthor-([a-z0-9_.@-]+) author-(\d+)\b`)

// checkAuthors requests ?author=1, 2, ...: WordPress redirects each to the
// author's archive, /author/<slug>/, or (with plain permalinks) shows it,
// with the slug in the body's classes. It reports them (a site that closes
// the REST API's list often leaves these open), and returns the slugs not
// already known.
func checkAuthors(ctx context.Context, env *engine.Env, base *url.URL, known []string) []string {
	var found []string
	var first *httpx.Exchange
	var list []string
	misses := 0
	for id := 1; id <= maxAuthorIDs && misses < authorMisses; id++ {
		if ctx.Err() != nil {
			break
		}
		ex, err := env.HTTP.Get(ctx, base.ResolveReference(&url.URL{RawQuery: "author=" + strconv.Itoa(id)}).String())
		if err != nil {
			misses++
			continue
		}
		slug := ""
		switch code := ex.Response.StatusCode; {
		case code == http.StatusOK:
			if m := wpAuthorClass.FindSubmatch(ex.Body); m != nil && string(m[2]) == strconv.Itoa(id) {
				slug = string(m[1])
			}
		case code >= 300 && code < 400:
			if loc, err := ex.Request.URL.Parse(ex.Response.Header.Get("Location")); err == nil && loc.Host == ex.Request.URL.Host {
				if m := wpAuthorPath.FindStringSubmatch(loc.Path); m != nil {
					slug, _ = url.PathUnescape(m[1])
				}
			}
		}
		if slug == "" {
			misses++
			continue
		}
		misses = 0
		if first == nil {
			first = ex
		}
		list = append(list, fmt.Sprintf("%d:%s", id, slug))
		if !slices.Contains(known, slug) {
			found = append(found, slug)
		}
	}
	if first != nil {
		emitUsers(env, first, strings.SplitN(list[0], ":", 2)[1], "author archives", list)
	}
	return found
}

// emitUsers reports users listed one way. Each way is its own finding (Key):
// closing one leaves the other open, and both may be on the same path
// (?rest_route= and ?author= on a site without pretty permalinks).
func emitUsers(env *engine.Env, ex *httpx.Exchange, highlight, technique string, list []string) {
	ev := ex.Evidence()
	ev.Highlight = highlight
	ev.Data = map[string]string{"users": strings.Join(list, ", "), "count": strconv.Itoa(len(list)), "technique": technique}
	env.Emit(finding.Finding{
		RuleID: ruleWPUsers, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: ex.Request.URL.String(), Method: ex.Request.Method},
		Key:      technique,
		Evidence: ev,
	})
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
