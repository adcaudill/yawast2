package discovery

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(WPRest{}) }

// WPRest reads a WordPress site's REST API index (/wp-json/, which every
// page links to as rel="https://api.w.org/") and fetches its plugins'
// GET routes, so the routes are pages (discovery.params guesses the
// parameters they don't declare) and their declared parameters injection
// points. No page links to a plugin's routes: a map plugin's markers
// endpoint (WP Google Maps' SQL injection, CVE-2019-10692) is only in the
// index. WordPress's own routes (wp/v2, oembed) are left to the crawl.
type WPRest struct{}

func (WPRest) Meta() engine.Meta {
	return engine.Meta{
		ID:   "discovery.wp-rest",
		Name: "WordPress REST routes",
		Description: "Reads a WordPress site's REST API index and fetches its plugins' GET routes, making them pages " +
			"and their declared parameters injection points.",
		Phase:         engine.PhaseAnalysis, // after the crawl, which finds the index's link
		Intrusiveness: engine.Safe,
		Tags:          []string{"discovery", "api", "wordpress"},
		Observes:      []string{"wordpress.rest"},
	}
}

// maxWPRoutes bounds the routes fetched.
const maxWPRoutes = 60

var (
	wpAPILink = regexp.MustCompile(`(?i)<link[^>]+rel=["']https://api\.w\.org/["'][^>]*href=["']([^"']+)["']|<link[^>]+href=["']([^"']+)["'][^>]*rel=["']https://api\.w\.org/["']`)
	// wpRouteGroup is a route's regex group: an optional one is left out,
	// a named one (an id) given a value.
	wpRouteGroup = regexp.MustCompile(`\(\?P<(\w+)>[^()]*(?:\([^()]*\)[^()]*)*\)|\([^()]*\)\?`)
)

// wpCoreNamespaces are WordPress's own.
var wpCoreNamespaces = map[string]bool{"wp/v2": true, "oembed/1.0": true, "wp-site-health/v1": true, "wp-block-editor/v1": true}

func (WPRest) Run(ctx context.Context, env *engine.Env) error {
	root := wpAPIRoot(env)
	if root == nil {
		return nil // not WordPress, or its API isn't linked
	}
	ex, err := env.HTTP.Get(ctx, root.String())
	if err != nil || ex.Response.StatusCode != http.StatusOK {
		return nil
	}
	var index struct {
		Routes map[string]struct {
			Namespace string `json:"namespace"`
			Endpoints []struct {
				Methods []string        `json:"methods"`
				Args    json.RawMessage `json:"args"` // an object, or [] for none (PHP's empty array)
			} `json:"endpoints"`
		} `json:"routes"`
	}
	if json.Unmarshal(ex.Body, &index) != nil || len(index.Routes) == 0 {
		return nil
	}
	routes := make([]string, 0, len(index.Routes))
	for r := range index.Routes {
		routes = append(routes, r)
	}
	sort.Strings(routes)
	var pages []*httpx.Exchange
	var pts []inject.Point
	var fetched []string
	for _, route := range routes {
		rt := index.Routes[route]
		if wpCoreNamespaces[rt.Namespace] || rt.Namespace == "" || "/"+rt.Namespace == route || len(fetched) >= maxWPRoutes {
			continue
		}
		var args map[string]map[string]any
		get := false
		for _, e := range rt.Endpoints {
			for _, m := range e.Methods {
				if m == http.MethodGet {
					get, args = true, nil
					_ = json.Unmarshal(e.Args, &args)
				}
			}
		}
		path, ok := wpRoutePath(route)
		if !get || !ok {
			continue
		}
		u := wpRouteURL(root, path)
		q := u.Query()
		for name, a := range args {
			if name == "context" || name == "_locale" {
				continue
			}
			q.Set(name, wpArgValue(a))
		}
		u.RawQuery = q.Encode()
		if inject.HazardOf(http.MethodGet, u, inject.Signals{}).Found() {
			continue
		}
		rex, err := env.HTTP.Get(ctx, u.String())
		if err != nil {
			continue
		}
		fetched = append(fetched, route)
		if rex.Response.StatusCode == http.StatusOK {
			pages = append(pages, rex)
		}
		for _, p := range inject.FromURL(u, "wp-json@"+root.String()) {
			if p.Name != "rest_route" {
				pts = append(pts, p)
			}
		}
	}
	engine.Append(env.KB, facts.Pages, pages...)
	added := 0
	if len(pts) > 0 {
		added = facts.AddPoints(env, pts...)
	}
	if len(fetched) > 0 {
		env.Observe(finding.Observation{Kind: "wordpress.rest", Subject: root.String(), Items: fetched,
			Data: map[string]string{"routes": strconv.Itoa(len(fetched)), "points": strconv.Itoa(added)}})
	}
	return nil
}

// wpAPIRoot is the REST API's root a collected page links to, on the
// target's host.
func wpAPIRoot(env *engine.Env) *url.URL {
	for _, ex := range facts.SortedPages(env.KB) {
		m := wpAPILink.FindSubmatch(ex.Body)
		if m == nil {
			continue
		}
		href := string(m[1]) + string(m[2])
		u, err := ex.Request.URL.Parse(strings.ReplaceAll(href, "&#038;", "&"))
		if err == nil && strings.EqualFold(u.Host, env.Target.Host) {
			return u
		}
	}
	return nil
}

// wpRoutePath is a route with its regex groups resolved: an optional one
// left out, a named one given "1". ok is false for a route still holding
// regex syntax.
func wpRoutePath(route string) (string, bool) {
	p := wpRouteGroup.ReplaceAllStringFunc(route, func(g string) string {
		if strings.HasPrefix(g, "(?P<") {
			return "1"
		}
		return ""
	})
	return p, !strings.ContainsAny(p, `()[]?*+\^$|`)
}

// wpRouteURL is the route's URL under the API's root: /wp-json/<route>,
// or, without pretty permalinks, ?rest_route=<route>.
func wpRouteURL(root *url.URL, path string) *url.URL {
	u := *root
	if rr := root.Query().Get("rest_route"); rr != "" || strings.Contains(root.RawQuery, "rest_route") {
		q := root.Query()
		q.Set("rest_route", path)
		u.RawQuery = q.Encode()
		return &u
	}
	u.Path = strings.TrimSuffix(root.Path, "/") + path
	u.RawQuery = ""
	return &u
}

// wpArgValue is a value for a declared parameter: its default, its first
// allowed value, or one of its type.
func wpArgValue(a map[string]any) string {
	if d, ok := a["default"]; ok {
		switch v := d.(type) {
		case string:
			if v != "" {
				return v
			}
		case float64:
			return strconv.FormatFloat(v, 'f', -1, 64)
		case bool:
			return strconv.FormatBool(v)
		}
	}
	if e, ok := a["enum"].([]any); ok && len(e) > 0 {
		if s, ok := e[0].(string); ok {
			return s
		}
	}
	switch a["type"] {
	case "integer", "number":
		return "1"
	case "boolean":
		return "true"
	}
	return "test"
}
