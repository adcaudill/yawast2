package discovery

import (
	"context"
	"net/http"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/inject"
)

func init() { engine.Register(PathParams{}) }

// maxPathPoints bounds the path points one scan adds.
const maxPathPoints = 100

// idSegment recognizes path segments that are identifiers: numbers, UUIDs,
// and long hex strings (object IDs, hashes).
var idSegment = regexp.MustCompile(`^(?:\d{1,18}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{24}|[0-9a-fA-F]{32})$`)

// PathParams makes identifiers in the paths of crawled pages injection
// points: /product/42 becomes a point for the 42, so the injection checks
// test it like the id in /product?id=42. Only segments that look like
// identifiers (numbers, UUIDs, long hex strings) are taken, and pages that
// differ only in that segment are one point. It sends no requests.
type PathParams struct{}

func (PathParams) Meta() engine.Meta {
	return engine.Meta{
		ID:   "discovery.path-params",
		Name: "Path parameters",
		Description: "Makes identifiers in the paths of crawled pages (numbers, UUIDs, long hex strings) " +
			"injection points.",
		Phase:         engine.PhaseAnalysis, // after the crawl; before the injection checks
		Intrusiveness: engine.Passive,
		Tags:          []string{"discovery"},
	}
}

func (PathParams) Run(_ context.Context, env *engine.Env) error {
	seen := map[string]bool{}
	var pts []inject.Point
	for _, ex := range facts.SortedPages(env.KB) {
		u := ex.Request.URL
		if ex.Request.Method != http.MethodGet || ex.Response.StatusCode >= 400 || staticExt.MatchString(u.Path) || strings.HasSuffix(strings.ToLower(u.Path), ".js") ||
			!strings.EqualFold(u.Host, env.Target.Host) {
			continue
		}
		segs := strings.Split(u.EscapedPath(), "/")
		for i, seg := range segs {
			if i == 0 || !idSegment.MatchString(seg) {
				continue
			}
			p := inject.Point{Method: http.MethodGet, URL: u, Location: inject.LocPath, Segment: i, Value: seg,
				Name: "path[" + strings.Join(segs[1:i], "/") + "/{}]", Source: "path@" + u.String()}
			if k := p.Key(); !seen[k] && len(pts) < maxPathPoints {
				seen[k] = true
				pts = append(pts, p)
			}
		}
	}
	engine.Append(env.KB, facts.Points, pts...)
	return nil
}
