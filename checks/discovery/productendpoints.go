package discovery

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/endpoints"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/inject"
)

func init() { engine.Register(ProductEndpoints{}) }

// ProductEndpoints makes the parameterized endpoints of the products it
// recognizes injection points (internal/endpoints' catalog): an XML-RPC
// handler, an RPC script, an API that takes a URL, which nothing on the
// site links to. A product is recognized by the collected pages (a marker
// in a page, a response header) or, failing that, one request of its own.
// A GET endpoint is added if it isn't answered 404; one with a body is
// added as is (the injection checks send bodies at --level intrusive).
// The generic checks then test them as anything the crawl finds.
type ProductEndpoints struct{}

func (ProductEndpoints) Meta() engine.Meta {
	return engine.Meta{
		ID:   "discovery.product-endpoints",
		Name: "Product endpoints",
		Description: "Recognizes products from the collected pages and makes their known parameterized endpoints " +
			"(XML-RPC handlers, RPC scripts, APIs taking a URL) injection points for the generic checks.",
		Phase:         engine.PhaseAnalysis, // after the crawl; before the injection checks
		Intrusiveness: engine.Safe,
		After:         []string{"discovery.render"},
		Tags:          []string{"discovery", "injection"},
	}
}

func (ProductEndpoints) Run(ctx context.Context, env *engine.Env) error {
	origin := env.Target.Scheme + "://" + env.Target.Host
	var pages []struct {
		body   []byte
		header http.Header
	}
	for _, ex := range facts.SortedPages(env.KB) {
		if strings.EqualFold(ex.Request.URL.Host, env.Target.Host) {
			pages = append(pages, struct {
				body   []byte
				header http.Header
			}{ex.Body, ex.Response.Header})
		}
	}
	for _, prod := range endpoints.All() {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !recognized(ctx, env, prod, pages, origin) {
			continue
		}
		if len(prod.Directories) > 0 {
			engine.Append(env.KB, facts.ProductDirs, prod.Directories...)
		}
		var added []inject.Point
		for _, e := range prod.Endpoints {
			u, err := url.Parse(origin + e.Path)
			if err != nil {
				continue
			}
			// {origin} in a sample: the site's own address (an endpoint that
			// takes only URLs on its own host).
			body := strings.ReplaceAll(e.Body, "{origin}", url.QueryEscape(origin))
			u.RawQuery = strings.ReplaceAll(e.Query, "{origin}", url.QueryEscape(origin))
			if e.Method == http.MethodGet && e.Body == "" && !e.AnyStatus {
				ex, err := env.HTTP.Get(ctx, u.String())
				if err != nil || ex.Response.StatusCode == http.StatusNotFound {
					continue
				}
			}
			pts := inject.FromRequest(e.Method, u, e.ContentType, body, nil, "catalog@"+prod.Name)
			if len(e.Headers) > 0 {
				for i := range pts {
					h := pts[i].Header.Clone()
					if h == nil {
						h = http.Header{}
					}
					for k, v := range e.Headers {
						h.Set(k, strings.ReplaceAll(v, "{origin}", origin))
					}
					pts[i].Header = h
				}
			}
			added = append(added, pts...)
		}
		if len(added) > 0 {
			engine.Append(env.KB, facts.Points, added...)
			env.Note(prod.Name + " recognized: " + strconv.Itoa(len(added)) + " inputs of its known endpoints added for the injection checks")
		}
	}
	return nil
}

// recognized reports whether the pages show prod, or its probe does.
func recognized(ctx context.Context, env *engine.Env, prod endpoints.Product, pages []struct {
	body   []byte
	header http.Header
}, origin string) bool {
	for _, p := range pages {
		if prod.MatchPage(p.body, p.header.Get) {
			return true
		}
	}
	var bodies [][]byte
	for _, p := range pages {
		bodies = append(bodies, p.body)
	}
	if prod.Probe == nil || !prod.ProbeAllowed(bodies) {
		return false
	}
	ex, err := env.HTTP.Get(ctx, origin+prod.Probe.Path)
	return err == nil && prod.MatchProbe(ex.Body)
}
