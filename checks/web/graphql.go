package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/apidesc"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(GraphQL{}) }

const ruleGraphQLIntrospection = "http.graphql.introspection"

// graphQLPaths are where GraphQL endpoints are commonly served, relative to
// the site root.
var graphQLPaths = []string{"/graphql", "/api/graphql", "/v1/graphql", "/graphql/v1", "/query"}

// maxGraphQLEndpoints bounds the endpoints probed (the common paths plus
// crawled URLs that look like GraphQL endpoints).
const maxGraphQLEndpoints = 10

// introspectionQuery asks for the schema's root types and type names: enough
// to show introspection works, without the full schema.
const introspectionQuery = `query IntrospectionProbe { __schema { queryType { name } mutationType { name } types { name } } }`

// GraphQL finds GraphQL endpoints at common paths (and crawled URLs ending
// in "graphql") and checks whether they answer introspection queries,
// which hand anyone the API's full schema: every query, mutation, and
// field, including ones the client never uses. Each endpoint found is
// recorded as an observation, with introspection enabled or disabled.
type GraphQL struct{}

func (GraphQL) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.graphql",
		Name: "GraphQL introspection",
		Description: "Looks for GraphQL endpoints at common paths and crawled URLs, checks whether they answer " +
			"introspection queries, and makes the arguments of the schema's queries injection points.",
		Phase:         engine.PhaseAnalysis, // before the injection checks, which test its points
		Intrusiveness: engine.Safe,
		Tags:          []string{"api", "graphql"},
		Rules:         []string{ruleGraphQLIntrospection},
		Observes:      []string{"graphql"},
	}
}

func (GraphQL) Run(ctx context.Context, env *engine.Env) error {
	if len(env.Settings.GraphQLSchema) > 0 {
		if err := schemaFromFile(env); err != nil {
			return err
		}
	}
	var first *httpx.Exchange
	var firstR *introspection
	var enabled []string
	type result struct {
		endpoint string
		r        *introspection
	}
	var found []result
	for _, endpoint := range graphQLEndpoints(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		ex, r := introspect(ctx, env.HTTP, endpoint)
		if r == nil {
			continue
		}
		found = append(found, result{endpoint, r})
		if r.enabled {
			enabled = append(enabled, endpoint)
			if first == nil {
				first, firstR = ex, r
			}
		}
	}
	points := -1
	if first != nil {
		emitIntrospection(env, first, firstR, enabled)
		points = schemaPoints(ctx, env, first)
	}
	for _, f := range found {
		o := finding.Observation{Kind: "graphql", Subject: f.endpoint, Value: "introspection disabled"}
		if f.r.enabled {
			o.Value = "introspection enabled"
		}
		if points >= 0 && f.endpoint == enabled[0] {
			o.Data = map[string]string{"points": strconv.Itoa(points)}
		}
		env.Observe(o)
	}
	return nil
}

// maxSchemaBytes bounds the schema read to build injection points.
const maxSchemaBytes = 8 << 20

// schemaPoints asks the endpoint that answered introspection (ex) for the
// schema's fields and arguments, and makes its query fields injection points
// (apidesc.GraphQLPoints). It needs an endpoint that answers POST, as the
// points are POST requests. It returns the number of points, or -1 when the
// schema could not be read.
func schemaPoints(ctx context.Context, env *engine.Env, ex *httpx.Exchange) int {
	if ex.Request.Method != http.MethodPost {
		env.Note("the GraphQL endpoint " + ex.Request.URL.String() + " answers only GET; its fields were not tested")
		return -1
	}
	endpoint := *ex.Request.URL
	endpoint.RawQuery = ""
	body, _ := json.Marshal(map[string]string{"query": apidesc.SchemaQuery})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return -1
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := env.HTTP.DoWithLimit(req, maxSchemaBytes)
	if err != nil {
		return -1
	}
	schema, err := apidesc.ParseSchema(resp.Body)
	if err != nil {
		env.Note("the GraphQL schema at " + endpoint.String() + " could not be read: " + err.Error())
		return -1
	}
	pts := apidesc.GraphQLPoints(&endpoint, schema)
	engine.Append(env.KB, facts.Points, pts...)
	return len(pts)
}

// emitIntrospection reports introspection once per site, at the first
// endpoint that answered (a server often answers on several paths), listing
// the others.
func emitIntrospection(env *engine.Env, ex *httpx.Exchange, r *introspection, endpoints []string) {
	ev := ex.Evidence()
	ev.Payload = introspectionQuery
	ev.Highlight = `"__schema"`
	ev.Data = map[string]string{"method": ex.Request.Method}
	if r.queryType != "" {
		ev.Data["query_type"] = r.queryType
	}
	if r.mutationType != "" {
		ev.Data["mutation_type"] = r.mutationType
	}
	if r.types > 0 {
		ev.Data["types"] = strconv.Itoa(r.types)
	}
	if len(endpoints) > 1 {
		ev.Data["also_at"] = strings.Join(endpoints[1:], ", ")
	}
	env.Emit(finding.Finding{
		RuleID: ruleGraphQLIntrospection, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: endpoints[0], Method: ex.Request.Method}, Evidence: ev,
	})
}

// graphQLEndpoints lists the URLs to probe: the common paths on the
// target's site, then same-site crawled URLs whose path ends in "graphql".
func graphQLEndpoints(env *engine.Env) []string {
	var out []string
	seen := map[string]bool{}
	add := func(u *url.URL) {
		v := (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
		if !seen[v] && len(out) < maxGraphQLEndpoints {
			seen[v] = true
			out = append(out, v)
		}
	}
	for _, p := range graphQLPaths {
		add(env.Target.ResolveReference(&url.URL{Path: p}))
	}
	for _, ex := range pages(env) {
		u := ex.Request.URL
		if strings.EqualFold(u.Host, env.Target.Host) && strings.HasSuffix(strings.ToLower(strings.TrimSuffix(u.Path, "/")), "graphql") {
			add(u)
		}
	}
	return out
}

type introspection struct {
	enabled                 bool
	queryType, mutationType string
	types                   int
}

// introspect sends the introspection query to endpoint, as a JSON POST and
// then (if that is not answered as GraphQL) as a GET. It returns nil when
// the endpoint does not answer as GraphQL.
func introspect(ctx context.Context, c *httpx.Client, endpoint string) (*httpx.Exchange, *introspection) {
	body, _ := json.Marshal(map[string]string{"query": introspectionQuery})
	if req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body)); err == nil {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		if ex, err := c.Do(req); err == nil {
			if r := parseGraphQL(ex); r != nil {
				return ex, r
			}
		}
	}
	q := url.Values{"query": {introspectionQuery}}
	ex, err := c.Get(ctx, endpoint+"?"+q.Encode())
	if err != nil {
		return nil, nil
	}
	if r := parseGraphQL(ex); r != nil {
		return ex, r
	}
	return nil, nil
}

// parseGraphQL reads a GraphQL response: a JSON object with "data" or
// "errors". Introspection is enabled when data.__schema is present.
func parseGraphQL(ex *httpx.Exchange) *introspection {
	if ex.Response.StatusCode >= 500 {
		return nil
	}
	var resp struct {
		Data *struct {
			Schema *struct {
				QueryType    *struct{ Name string }  `json:"queryType"`
				MutationType *struct{ Name string }  `json:"mutationType"`
				Types        []struct{ Name string } `json:"types"`
			} `json:"__schema"`
		} `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(ex.Body, &resp); err != nil {
		// A schema larger than the body limit is cut off; it still shows
		// introspection works.
		if ex.Truncated && bytes.Contains(ex.Body, []byte(`"__schema"`)) && bytes.Contains(ex.Body, []byte(`"queryType"`)) {
			return &introspection{enabled: true}
		}
		return nil
	}
	if resp.Data == nil || resp.Data.Schema == nil {
		// Without a schema, only an error about introspection itself shows
		// a GraphQL server: other errors are also how some servers answer
		// any unknown path.
		for _, e := range resp.Errors {
			if m := strings.ToLower(e.Message); strings.Contains(m, "introspection") || strings.Contains(m, "__schema") {
				return &introspection{}
			}
		}
		return nil
	}
	r, schema := &introspection{enabled: true}, resp.Data.Schema
	if schema.QueryType != nil {
		r.queryType = schema.QueryType.Name
	}
	if schema.MutationType != nil {
		r.mutationType = schema.MutationType.Name
	}
	for _, t := range schema.Types {
		if !strings.HasPrefix(t.Name, "__") {
			r.types++
		}
	}
	return r
}

// schemaFromFile makes the query fields of the schema given with
// --graphql-schema injection points, at --graphql-url (default /graphql).
func schemaFromFile(env *engine.Env) error {
	schema, err := apidesc.ParseSchemaFile(env.Settings.GraphQLSchema)
	if err != nil {
		return fmt.Errorf("--graphql-schema: %w", err)
	}
	ref := env.Settings.GraphQLURL
	if ref == "" {
		ref = "/graphql"
	}
	endpoint, err := env.Target.Parse(ref)
	if err != nil {
		return fmt.Errorf("--graphql-url: %w", err)
	}
	pts := apidesc.GraphQLPoints(endpoint, schema)
	engine.Append(env.KB, facts.Points, pts...)
	env.Observe(finding.Observation{Kind: "graphql", Subject: endpoint.String(), Value: "schema from --graphql-schema",
		Data: map[string]string{"points": strconv.Itoa(len(pts))}})
	return nil
}
