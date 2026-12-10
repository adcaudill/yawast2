package discovery

import (
	"regexp"
	"sort"
	"strings"
)

// Client-side routes: the pages a single-page application draws itself,
// which have no links a crawl can follow (Angular's router config, React
// Router's, Vue Router's), and the query parameters its code reads.

var (
	// routePath is a route in a router's table: path: "x", path: 'x/:id',
	// path: `x` (minified Angular), or a JSX path="/x".
	routePath = regexp.MustCompile("(?:\\bpath\\s*:\\s*|\\bpath=)[\"'`](/?[A-Za-z0-9_-]+(?:/[A-Za-z0-9_:-]+)*/?)[\"'`]")
	// domRoute is a hash route in the rendered page, as a fragment:
	// href="#/contact", href="#!/contact", href="start.mvc#lesson/Intro.lesson"
	// (WebGoat's), or Angular's routerlink="/contact".
	domRoute = regexp.MustCompile(`(?i)(?:href="[^"#]*#(!?/?[A-Za-z][\w.-]*(?:/[\w.-]*)*|!?/[^"#?]*)(?:\?[^"]*)?"|routerlink="(/[^"]*)")`)
	// navigatePair is a navigation with query parameters: Angular's
	// navigate([`/track-result`],{queryParams:{id:t}}).
	navigatePair = regexp.MustCompile("navigate(?:ByUrl)?\\(\\[\\s*[\"'`](/?[A-Za-z0-9/_-]+)[\"'`][^\\]]*\\][^)]{0,80}?queryParams\\s*:\\s*\\{([^}]{1,120})\\}")
	// queryRead is code reading a query parameter: queryParams.q,
	// queryParamMap.get('q'), URLSearchParams(...).get('q').
	queryRead = regexp.MustCompile("(?:queryParams\\.|queryParamMap\\.get\\(\\s*[\"'`]|searchParams\\.get\\(\\s*[\"'`]|\\)\\.get\\(\\s*[\"'`])([A-Za-z_][A-Za-z0-9_]{0,30})")
	pairKey   = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]{0,30})\s*:`)
)

// minRoutes is how many route-like paths a script needs before they're
// taken for a router's table (one path: "x" can be anything).
const minRoutes = 4

// routeTable returns the routes in the scripts' router tables, without
// a leading slash; parameters (:id) are filled in with 1.
func routeTable(scripts [][]byte) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range scripts {
		ms := routePath.FindAllSubmatch(s, -1)
		if len(ms) < minRoutes {
			continue
		}
		for _, m := range ms {
			r := strings.Trim(string(m[1]), "/")
			if r == "" || strings.Contains(r, "engine.io") || strings.Contains(r, "socket.io") {
				continue
			}
			parts := strings.Split(r, "/")
			for i, p := range parts {
				if strings.HasPrefix(p, ":") {
					parts[i] = "1"
				}
			}
			r = strings.Join(parts, "/")
			if !seen[r] {
				seen[r] = true
				out = append(out, r)
			}
		}
	}
	sort.Strings(out)
	return out
}

// clientParams returns the query parameters the scripts navigate to each
// route with (route, without a leading slash: names), and every name the
// code reads from a query.
func clientParams(scripts [][]byte) (map[string][]string, []string) {
	pairs := map[string][]string{}
	seen := map[string]bool{}
	var names []string
	add := func(n string) {
		if !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	for _, s := range scripts {
		for _, m := range navigatePair.FindAllSubmatch(s, -1) {
			route := strings.Trim(string(m[1]), "/")
			for _, k := range pairKey.FindAllSubmatch(m[2], -1) {
				pairs[route] = append(pairs[route], string(k[1]))
				add(string(k[1]))
			}
		}
		for _, m := range queryRead.FindAllSubmatch(s, -1) {
			if n := string(m[1]); n != "subscribe" && n != "pipe" && n != "get" {
				add(n)
			}
		}
	}
	sort.Strings(names)
	return pairs, names
}

// domRoutes returns the fragments of the hash routes (and router links)
// the rendered page links to, as the app writes them: /contact,
// !/about, lesson/Intro.lesson.
func domRoutes(html string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range domRoute.FindAllStringSubmatch(html, -1) {
		r := m[1]
		if r == "" {
			r = m[2]
		}
		if strings.Trim(r, "/!") == "" || !strings.Contains(strings.TrimLeft(r, "!/"), "/") && !strings.HasPrefix(r, "/") && !strings.HasPrefix(r, "!/") {
			continue // the page itself, or an anchor (#top)
		}
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	return out
}

// scriptPath is a quoted absolute path in a script: "/profile",
// `/rest/products`, '/api/Users'.
var scriptPath = regexp.MustCompile("[\"'`](/[A-Za-z][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_.-]+)*/?)(?:\\?[^\"'`\\s]*)?[\"'`]")

// scriptPaths returns the absolute paths the scripts name, without query
// strings: a single-page app's API and the server pages it links to by
// script (Juice Shop's /profile), which no HTML links to.
func scriptPaths(scripts [][]byte) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range scripts {
		for _, m := range scriptPath.FindAllSubmatch(s, -1) {
			p := string(m[1])
			if seen[p] || len(p) > 100 || strings.Contains(p, "//") {
				continue
			}
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}
