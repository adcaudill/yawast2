package discovery

import (
	"context"
	"slices"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/inject"
)

func init() { engine.Register(Target{}) }

// Target makes the parameters of the target request injection points: the
// target URL's query, and the body given with --data (form-urlencoded or
// JSON). They are tested first, with the values given, so a single request
// can be tested without crawling: yawast scan 'https://x/item.php?id=1'
// --checks inject.sqli. It sends no requests.
type Target struct{}

func (Target) Meta() engine.Meta {
	return engine.Meta{
		ID:   "discovery.target",
		Name: "Target request parameters",
		Description: "Adds the target request's parameters (its query string, and the body given with --data) as " +
			"injection points, so one request can be tested without a crawl.",
		Phase:         engine.PhaseDiscovery,
		Intrusiveness: engine.Passive,
		Tags:          []string{"discovery", "injection"},
	}
}

func (Target) Run(_ context.Context, env *engine.Env) error {
	method, ct, body := "GET", "", ""
	if r := env.Settings.Request; r != nil {
		method, ct, body = r.Method, r.ContentType, r.Body
	}
	pts := inject.FromRequest(method, env.Target, ct, body, nil, "target")
	engine.Append(env.KB, facts.TargetPoints, pts...)
	var missing []string
	for _, name := range env.Settings.Params {
		if !slices.ContainsFunc(pts, func(p inject.Point) bool { return p.Name == name }) {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		env.Note("the target request has no parameter " + strings.Join(missing, ", ") +
			"; it is tested only if the crawl finds it elsewhere")
	}
	return nil
}
