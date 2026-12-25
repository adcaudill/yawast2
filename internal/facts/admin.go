package facts

import (
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"unicode"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/inject"
)

// The administration area: a signed-in administrator's pages that set up
// the site rather than hold its content (Redmine's /settings, /trackers,
// /issue_statuses, /groups, /users; Gitea's /admin/...). Its forms change
// how the site works for everyone: a scan of Redmine as its administrator
// saved its settings and added a hundred trackers, statuses, and groups. A
// request other than GET to it is held (see InAdminArea), unless
// --destructive; its pages are still crawled and tested. So are its forms
// that add content (inject.AddsAdminContent).
//
// It is found from the collected pages: the hub (a page linked as
// "Administration", "Admin", "Site administration", or whose path ends in
// admin or administration), and the pages the hub links to that the site's
// home page doesn't (the hub shows the site's navigation too).

// adminArea is the administration area found, and from how many pages:
// found again when more are collected.
var adminArea = engine.NewKey[adminAreaCache]("admin.area")

type adminAreaCache struct {
	pages int
	area  *AdminAreaInfo
}

// AdminAreaInfo is the administration area: its hub, and the paths under
// it (each a prefix: /trackers covers /trackers/new).
type AdminAreaInfo struct {
	Hub   string
	Paths []string
}

// adminWords may make up an administration link's text (its text, title,
// and aria-label together: "Administration Administration").
var adminWords = map[string]bool{"site": true, "system": true, "server": true, "admin": true, "administration": true,
	"panel": true, "area": true, "console": true}

// isAdminLabel reports whether a link's text names the administration.
func isAdminLabel(text string) bool {
	ws := strings.FieldsFunc(strings.ToLower(text), func(r rune) bool { return !unicode.IsLetter(r) })
	named := false
	for _, w := range ws {
		if !adminWords[w] {
			return false
		}
		named = named || w == "admin" || w == "administration"
	}
	return named
}

// AdminArea returns the administration area the collected pages show
// (nil without one), found once.
func AdminArea(env *engine.Env) *AdminAreaInfo {
	n := len(engine.Slice(env.KB, Pages))
	if c, ok := engine.Get(env.KB, adminArea); ok && c.pages == n {
		return c.area
	}
	a := findAdminArea(env)
	prev, _ := engine.Get(env.KB, adminArea)
	engine.Set(env.KB, adminArea, adminAreaCache{pages: n, area: a})
	if env.Log != nil && a != nil && (prev.area == nil || prev.area.Hub != a.Hub || len(prev.area.Paths) != len(a.Paths)) {
		env.Log.Debug("administration area", "hub", a.Hub, "paths", a.Paths)
	}
	return a
}

func findAdminArea(env *engine.Env) *AdminAreaInfo {
	pages := SortedPages(env.KB)
	hubs := map[string]bool{}
	sameHost := func(u *url.URL) bool { return u != nil && strings.EqualFold(u.Host, env.Target.Host) }
	for _, ex := range pages {
		if ex.Request.Method != http.MethodGet || ex.Response.StatusCode != http.StatusOK {
			continue
		}
		if b := path.Base(strings.TrimSuffix(ex.Request.URL.Path, "/")); (b == "admin" || b == "administration") && !recordPath(ex.Request.URL.Path) {
			hubs[ex.Request.URL.Path] = true
		}
		links, _ := htmlx.ParseLinks(ex.Request.URL, ex.Body)
		for _, l := range links {
			if l.Anchor && sameHost(l.URL) && isAdminLabel(l.Text) && !recordPath(l.URL.Path) {
				hubs[l.URL.Path] = true
			}
		}
	}
	if len(hubs) == 0 {
		return nil
	}
	// The site's navigation: what its home page links to.
	common := map[string]bool{"/": true, env.Target.Path: true}
	if root, ok := engine.Get(env.KB, Root); ok && root != nil {
		links, _ := htmlx.ParseLinks(root.Request.URL, root.Body)
		for _, l := range links {
			if sameHost(l.URL) && !hubs[l.URL.Path] {
				common[l.URL.Path] = true
			}
		}
	}
	// As the scan sees it signed in: Root was fetched before, without the
	// menu an account gets (with only that, Gogs's administrator's own
	// repositories, issues, and profile, in the menu on every page, were
	// taken for the administration, and none of their forms tested). A
	// menu may hold the site's setup too, which stays the area's.
	for _, ex := range pages {
		if ex.Request.Method != http.MethodGet || ex.Response.StatusCode != http.StatusOK || hubs[ex.Request.URL.Path] ||
			strings.TrimSuffix(ex.Request.URL.Path, "/") != strings.TrimSuffix(env.Target.Path, "/") {
			continue
		}
		links, _ := htmlx.ParseLinks(ex.Request.URL, ex.Body)
		for _, l := range links {
			if sameHost(l.URL) && !hubs[l.URL.Path] && !setupPath.MatchString(strings.TrimPrefix(l.URL.Path, strings.TrimSuffix(env.Target.Path, "/"))) &&
				!inject.HazardOf(http.MethodPost, l.URL, inject.Signals{}).Found() {
				common[l.URL.Path] = true
			}
		}
	}
	a := &AdminAreaInfo{}
	own := ownPath(env)
	seen := map[string]bool{}
	add := func(p string) {
		p = strings.TrimSuffix(p, "/")
		if p != "" && !seen[p] && !common[p] && !common[p+"/"] && !own(p) {
			seen[p] = true
			a.Paths = append(a.Paths, p)
		}
	}
	for _, ex := range pages {
		if !hubs[ex.Request.URL.Path] || ex.Response.StatusCode != http.StatusOK {
			continue
		}
		if a.Hub == "" {
			a.Hub = ex.Request.URL.Path
		}
		add(ex.Request.URL.Path)
		links, _ := htmlx.ParseLinks(ex.Request.URL, ex.Body)
		for _, l := range links {
			if l.Anchor && sameHost(l.URL) {
				add(l.URL.Path)
			}
		}
	}
	if a.Hub == "" {
		return nil
	}
	return a
}

// setupPath is a path, from the site's root, that names what an
// administrator sets up. (/user/settings is an account's own.)
var setupPath = regexp.MustCompile(`(?i)^/(?:(?:\w+[-_]|site|sys|web|wp|server)?admin(?:istrat(?:ion|or))?(?:[-_]?(?:panel|area|console|center|cp|tools?))?|users|groups|roles|permissions|settings|config(?:uration)?|system|setup|core|` +
	`plugins|extensions|modules|themes|trackers|workflows|custom[-_]fields|enumerations|auth[-_]sources|integrations|webhooks)(?:/|$)`)

// ownPath tells the paths of the signed-in account's own space, named for
// it at the site's root (Gitea's and Gogs's /scanadmin: its profile, with
// its repositories and their issues under it). An administration page
// links to it from the site's menu, and an administrator's name is often
// like the administration's (scanadmin); taken for the area, none of its
// forms would be tested. A name that is the administration's own (admin)
// tells nothing.
func ownPath(env *engine.Env) func(string) bool {
	info, _ := engine.Get(env.KB, Session)
	name := strings.ToLower(info.User)
	name, _, _ = strings.Cut(name, "@")
	base := strings.TrimSuffix(env.Target.Path, "/") + "/"
	return func(p string) bool {
		first, _, _ := strings.Cut(strings.TrimPrefix(p, base), "/")
		return name != "" && strings.EqualFold(first, name) && !isAdminLabel(name) && !setupPath.MatchString("/"+name)
	}
}

// InAdminArea reports whether a request (other than GET or HEAD) to u
// would change the administration area's setup, and the area's path it's
// under.
func InAdminArea(env *engine.Env, method string, u *url.URL) (string, bool) {
	if env.Settings.Destructive || u == nil || method == http.MethodGet || method == http.MethodHead {
		return "", false
	}
	a := AdminArea(env)
	if a == nil {
		return "", false
	}
	if inject.AddsAdminContent(u.Path) {
		return "", false
	}
	p := strings.TrimSuffix(u.Path, "/")
	for _, prefix := range a.Paths {
		if p == prefix || strings.HasPrefix(p, prefix+"/") {
			return prefix, true
		}
	}
	return "", false
}

// recordCollections name collections whose members can be called "Admin":
// a user, a role, a group, a tag.
var recordCollections = map[string]bool{"user": true, "users": true, "u": true, "role": true, "roles": true, "group": true,
	"groups": true, "member": true, "members": true, "profile": true, "profiles": true, "people": true, "person": true,
	"author": true, "authors": true, "tag": true, "tags": true, "team": true, "teams": true, "account": true, "accounts": true}

// recordID is a segment identifying one record: a number, or a UUID.
var recordID = regexp.MustCompile(`(?i)^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`)

// recordPath reports whether a path is one record's page, linked as "Admin"
// because it's named that (BookStack: the user Admin's /user/admin, the
// role Admin's /settings/roles/1), not the administration: its last
// segment an ID, or the one before it a collection of users, roles, or
// the like.
func recordPath(p string) bool {
	segs := strings.FieldsFunc(p, func(r rune) bool { return r == '/' })
	if len(segs) == 0 {
		return false
	}
	if recordID.MatchString(segs[len(segs)-1]) {
		return true
	}
	return len(segs) >= 2 && recordCollections[strings.ToLower(segs[len(segs)-2])]
}
