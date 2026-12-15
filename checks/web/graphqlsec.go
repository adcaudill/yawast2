package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// The GraphQL endpoint's configuration, checked once it is found
// (validated against Apollo Server 5, GraphQL Yoga 5, express-graphql,
// graphene-django, and Strawberry in test/labs/graphql):
//
//   - Field suggestions: with introspection off, errors for misspelled
//     fields still name the real ones ("Did you mean "user"?"), which
//     rebuilds the schema a guess at a time.
//   - An IDE (GraphiQL, Playground, Apollo Sandbox, Altair, Voyager).
//   - Batching: an array of operations answered as one request, which
//     turns one request into many guesses past a per-request rate limit.
//     Aliases do the same in one operation; every server allows them, so
//     they are recorded with the endpoint, not reported.
//   - CSRF: a mutation run from a request a browser sends cross-site
//     without asking (a form post, multipart, text/plain, or GET). The
//     probe is mutation { __typename }, which runs no resolver.
const (
	ruleGraphQLSuggestions = "http.graphql.suggestions"
	ruleGraphQLIDE         = "http.graphql.ide"
	ruleGraphQLBatching    = "http.graphql.batching"
	ruleGraphQLCSRF        = "http.graphql.csrf"
	ruleGraphQLDepth       = "http.graphql.no-depth-limit"
)

// gqlResponse is a GraphQL response: data, and errors' messages.
type gqlResponse struct {
	Data   map[string]json.RawMessage `json:"data"`
	Errors []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

func readGQL(ex *httpx.Exchange) (*gqlResponse, bool) {
	var r gqlResponse
	if err := json.Unmarshal(ex.Body, &r); err != nil || (r.Data == nil && len(r.Errors) == 0) {
		return nil, false
	}
	return &r, true
}

// typename is data.__typename (or data[key]) as a string.
func (r *gqlResponse) typename(key string) string {
	var s string
	if r == nil || json.Unmarshal(r.Data[key], &s) != nil {
		return ""
	}
	return s
}

func postGQL(ctx context.Context, env *engine.Env, endpoint string, body any) (*httpx.Exchange, error) {
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	return env.HTTP.Do(req)
}

// guessFields are common root field names, each with an x added: not a
// field, but close enough to one for a server to suggest it.
var guessFields = []string{"userx", "usersx", "mex", "viewerx", "nodex", "searchx", "productx", "productsx", "orderx",
	"ordersx", "accountx", "postx", "postsx", "itemx", "itemsx", "customerx", "profilex", "settingsx", "adminx", "loginx"}

var (
	didYouMean = regexp.MustCompile(`Did you mean (.+?)\?`)
	quotedName = regexp.MustCompile(`["'\x{201c}]([_A-Za-z][_0-9A-Za-z]*)["'\x{201d}]`)
)

// suggestions sends a query of guessed field names and reports the names
// the errors suggest.
func graphQLSuggestions(ctx context.Context, env *engine.Env, endpoint string) {
	query := "query YwSuggest { " + strings.Join(guessFields, " ") + " }"
	ex, err := postGQL(ctx, env, endpoint, map[string]string{"query": query})
	if err != nil {
		return
	}
	r, ok := readGQL(ex)
	if !ok {
		return
	}
	var names []string
	for _, e := range r.Errors {
		m := didYouMean.FindStringSubmatch(e.Message)
		if m == nil {
			continue
		}
		for _, q := range quotedName.FindAllStringSubmatch(m[1], -1) {
			if !slices.Contains(names, q[1]) {
				names = append(names, q[1])
			}
		}
	}
	if len(names) == 0 {
		return
	}
	slices.Sort(names)
	ev := ex.Evidence()
	ev.Payload = query
	ev.Highlight = "Did you mean"
	ev.Data = map[string]string{"suggested": strings.Join(names, ", "), "count": strconv.Itoa(len(names))}
	env.Emit(finding.Finding{RuleID: ruleGraphQLSuggestions, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: endpoint, Method: http.MethodPost}, Evidence: ev})
}

// ideMarks recognize the IDEs' pages.
var ideMarks = []struct {
	name string
	re   *regexp.Regexp
}{
	{"GraphiQL", regexp.MustCompile(`(?i)graphiql(?:\.min)?\.(?:js|css)|id=["']?graphiql["'\s>]|<title>[^<]*graphiql`)},
	{"GraphQL Playground", regexp.MustCompile(`(?i)graphql[ -]playground`)},
	{"Apollo Sandbox", regexp.MustCompile(`new window\.EmbeddedSandbox\(`)},
	{"Apollo Explorer", regexp.MustCompile(`new window\.EmbeddedExplorer\(`)},
	{"Altair", regexp.MustCompile(`(?i)<title>\s*Altair`)},
	{"GraphQL Voyager", regexp.MustCompile(`(?i)graphql[ -]voyager`)},
}

// idePaths are where IDEs are served on their own, besides the endpoint.
var idePaths = []string{"/graphiql", "/playground", "/graphql/playground", "/graphql/graphiql", "/altair", "/voyager"}

// graphQLIDE asks each endpoint for HTML, then the usual endpoint and IDE
// paths (an endpoint that refused the scanner's queries, such as one that
// wants a CSRF token, can still serve its IDE), and reports the first IDE
// found.
func graphQLIDE(ctx context.Context, env *engine.Env, endpoints []string) {
	var urls []string
	for _, u := range endpoints {
		if !slices.Contains(urls, u) {
			urls = append(urls, u)
		}
	}
	for _, p := range append(slices.Clone(graphQLPaths), idePaths...) {
		if u := env.Target.ResolveReference(&url.URL{Path: p}).String(); !slices.Contains(urls, u) {
			urls = append(urls, u)
		}
	}
	for _, u := range urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		req.Header.Set("Accept", "text/html")
		ex, err := env.HTTP.Do(req)
		if err != nil || ex.Response.StatusCode != http.StatusOK || !isHTML(ex) {
			continue
		}
		for _, m := range ideMarks {
			if loc := m.re.FindString(string(ex.Body)); loc != "" {
				ev := ex.Evidence()
				ev.Highlight = loc
				ev.Data = map[string]string{"ide": m.name}
				env.Emit(finding.Finding{RuleID: ruleGraphQLIDE, Confidence: finding.ConfidenceCertain,
					Location: finding.Location{URL: u, Method: http.MethodGet}, Evidence: ev})
				return
			}
		}
	}
}

// graphQLBatching sends two operations in an array: a server that batches
// answers with an array of two results.
func graphQLBatching(ctx context.Context, env *engine.Env, endpoint string) {
	body := []map[string]string{{"query": "query YwBatchA { __typename }"}, {"query": "query YwBatchB { __typename }"}}
	ex, err := postGQL(ctx, env, endpoint, body)
	if err != nil {
		return
	}
	var rs []gqlResponse
	if json.Unmarshal(ex.Body, &rs) != nil || len(rs) != 2 || rs[0].typename("__typename") == "" || rs[1].typename("__typename") == "" {
		return
	}
	ev := ex.Evidence()
	ev.Payload = `[{"query":"query YwBatchA { __typename }"},{"query":"query YwBatchB { __typename }"}]`
	env.Emit(finding.Finding{RuleID: ruleGraphQLBatching, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: endpoint, Method: http.MethodPost}, Evidence: ev})
}

// maxAliases is how many aliases the alias probe asks for.
const maxAliases = 100

// graphQLAliases reports whether one operation with maxAliases aliases of
// __typename is answered in full.
func graphQLAliases(ctx context.Context, env *engine.Env, endpoint string) bool {
	var b strings.Builder
	b.WriteString("query YwAliases {")
	for i := range maxAliases {
		fmt.Fprintf(&b, " a%d: __typename", i)
	}
	b.WriteString(" }")
	ex, err := postGQL(ctx, env, endpoint, map[string]string{"query": b.String()})
	if err != nil {
		return false
	}
	r, ok := readGQL(ex)
	return ok && len(r.Data) == maxAliases && r.typename("a99") != ""
}

// csrfMutation runs no resolver: it names the mutation type.
const csrfMutation = "mutation YwCsrf { __typename }"

// graphQLCSRF sends csrfMutation as each request a browser sends
// cross-site without a preflight, and reports those that run it.
func graphQLCSRF(ctx context.Context, env *engine.Env, endpoint string) {
	type form struct {
		name string
		req  func() (*http.Request, error)
	}
	forms := []form{
		{"a form post (application/x-www-form-urlencoded)", func() (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodPost, endpoint,
				strings.NewReader(url.Values{"query": {csrfMutation}}.Encode()))
		}},
		{"multipart/form-data", func() (*http.Request, error) {
			var b bytes.Buffer
			w := multipart.NewWriter(&b)
			_ = w.WriteField("query", csrfMutation)
			_ = w.Close()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, &b)
			if err == nil {
				req.Header.Set("Content-Type", w.FormDataContentType())
			}
			return req, err
		}},
		{"text/plain", func() (*http.Request, error) {
			b, _ := json.Marshal(map[string]string{"query": csrfMutation})
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(b))
			if err == nil {
				req.Header.Set("Content-Type", "text/plain")
			}
			return req, err
		}},
		{"GET", func() (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?"+url.Values{"query": {csrfMutation}}.Encode(), nil)
		}},
	}
	var accepted []string
	var first *httpx.Exchange
	var mutationType string
	for _, f := range forms {
		req, err := f.req()
		if err != nil {
			continue
		}
		if f.name == forms[0].name {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		// A page's fetch() can send this without a preflight; with
		// text/html, servers that show GraphiQL answer with it instead.
		req.Header.Set("Accept", "application/json")
		ex, err := env.HTTP.Do(req)
		if err != nil {
			continue
		}
		if r, ok := readGQL(ex); ok && r.typename("__typename") != "" {
			accepted = append(accepted, f.name)
			if first == nil {
				first, mutationType = ex, r.typename("__typename")
			}
		}
	}
	if first == nil {
		return
	}
	ev := first.Evidence()
	ev.Payload = csrfMutation
	ev.Highlight = mutationType
	ev.Data = map[string]string{"accepted": strings.Join(accepted, ", "), "mutation_type": mutationType}
	conf := finding.ConfidenceFirm
	if cookiesSeen(env) {
		conf = finding.ConfidenceCertain
		ev.Data["cookies"] = "the site sets cookies, which a browser sends with these requests"
	} else {
		ev.Data["cookies"] = "none seen: this matters if the API reads credentials a browser sends by itself (cookies, HTTP authentication)"
	}
	env.Emit(finding.Finding{RuleID: ruleGraphQLCSRF, Confidence: conf,
		Location: finding.Location{URL: endpoint, Method: first.Request.Method}, Evidence: ev})
}

// cookiesSeen reports whether the site set a cookie on any page, or the
// scan sent one (a signed-in scan).
func cookiesSeen(env *engine.Env) bool {
	for _, ex := range pages(env) {
		if len(ex.Response.Header.Values("Set-Cookie")) > 0 || ex.Request.Header.Get("Cookie") != "" {
			return true
		}
	}
	return false
}

// depthQuery nests introspection 13 levels deep: within any sane depth
// limit's reach (10 is common), and cheap to answer (type names only).
const depthQuery = "query YwDepth { __schema { types { fields { type { ofType { ofType { ofType { ofType { ofType { " +
	"ofType { ofType { ofType { name } } } } } } } } } } } } }"

// graphQLDepth sends depthQuery, on an endpoint with introspection on, and
// reports one that answers it: no query depth limit, so nested queries
// (friends of friends of friends...) can cost the server without bound.
func graphQLDepth(ctx context.Context, env *engine.Env, endpoint string) {
	ex, err := postGQL(ctx, env, endpoint, map[string]string{"query": depthQuery})
	if err != nil {
		return
	}
	r, ok := readGQL(ex)
	if !ok || len(r.Errors) > 0 || len(r.Data["__schema"]) == 0 || string(r.Data["__schema"]) == "null" {
		return
	}
	ev := ex.Evidence()
	ev.Payload = depthQuery
	ev.Data = map[string]string{"depth": "13"}
	env.Emit(finding.Finding{RuleID: ruleGraphQLDepth, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: endpoint, Method: http.MethodPost}, Evidence: ev})
}
