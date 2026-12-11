package facts

import (
	"net/http"
	"net/url"
	"path"
	"strings"
	"unicode"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/htmlx"
)

// The administration area: a signed-in administrator's pages that set up
// the site rather than hold its content (Redmine's /settings, /trackers,
// /issue_statuses, /groups, /users; Gitea's /admin/...). Its forms change
// how the site works for everyone: a scan of Redmine as its administrator
// saved its settings and added a hundred trackers, statuses, and groups. A
// request other than GET to it is held (see InAdminArea), unless
// --destructive; its pages are still crawled and tested.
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
	engine.Set(env.KB, adminArea, adminAreaCache{pages: n, area: a})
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
		if b := path.Base(strings.TrimSuffix(ex.Request.URL.Path, "/")); b == "admin" || b == "administration" {
			hubs[ex.Request.URL.Path] = true
		}
		links, _ := htmlx.ParseLinks(ex.Request.URL, ex.Body)
		for _, l := range links {
			if l.Anchor && sameHost(l.URL) && isAdminLabel(l.Text) {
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
	a := &AdminAreaInfo{}
	seen := map[string]bool{}
	add := func(p string) {
		p = strings.TrimSuffix(p, "/")
		if p != "" && !seen[p] && !common[p] && !common[p+"/"] {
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
	p := strings.TrimSuffix(u.Path, "/")
	for _, prefix := range a.Paths {
		if p == prefix || strings.HasPrefix(p, prefix+"/") {
			return prefix, true
		}
	}
	return "", false
}
