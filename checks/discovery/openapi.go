package discovery

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/apidesc"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(OpenAPI{}) }

// openAPIMarker picks out responses worth parsing as API descriptions.
var openAPIMarker = regexp.MustCompile(`(?m)^\s*\{?\s*"?(?:openapi|swagger)"?\s*:`)

// OpenAPI reads the OpenAPI (Swagger) documents among the collected
// responses, such as one discovery.files found at /openapi.json, and makes
// their operations injection points, so the injection checks test an API
// no page links to. It sends no requests.
type OpenAPI struct{}

func (OpenAPI) Meta() engine.Meta {
	return engine.Meta{
		ID:   "discovery.openapi",
		Name: "OpenAPI operations",
		Description: "Turns the GET and POST operations of OpenAPI and Swagger documents found during the scan " +
			"into injection points.",
		Phase:         engine.PhaseAnalysis, // after the files probes and the crawl; before the injection checks
		Intrusiveness: engine.Passive,
		Tags:          []string{"discovery", "api"},
		Observes:      []string{"openapi"},
	}
}

func (OpenAPI) Run(ctx context.Context, env *engine.Env) error {
	seen := map[string]bool{}
	for _, ex := range facts.SortedPages(env.KB) {
		if err := ctx.Err(); err != nil {
			return err
		}
		u := ex.Request.URL
		key := u.Scheme + "://" + u.Host + u.Path
		if seen[key] || ex.Response.StatusCode != 200 || ex.Truncated || !openAPIMarker.Match(ex.Body) {
			continue
		}
		seen[key] = true
		doc, err := apidesc.ParseOpenAPI(u, ex.Body)
		if err != nil {
			env.Note(fmt.Sprintf("the API description at %s could not be read: %v", u, err))
			continue
		}
		if doc == nil {
			continue
		}
		engine.Append(env.KB, facts.Points, doc.Points...)
		data := map[string]string{
			"version": doc.Version, "base": doc.Base.String(), "operations": strconv.Itoa(doc.Operations),
			"tested": strconv.Itoa(doc.Tested), "points": strconv.Itoa(len(doc.Points)),
		}
		if len(doc.Skipped) > 0 {
			var why []string
			for reason, n := range doc.Skipped {
				why = append(why, fmt.Sprintf("%s: %d", reason, n))
			}
			sort.Strings(why)
			data["skipped"] = strings.Join(why, "; ")
		}
		env.Observe(finding.Observation{Kind: "openapi", Subject: u.String(), Value: doc.Title, Data: data})
	}
	return nil
}
