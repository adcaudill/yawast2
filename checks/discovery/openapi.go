package discovery

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/apidesc"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(OpenAPI{}) }

// openAPIMarker picks out responses worth parsing as API descriptions: a
// line that starts with the version key (YAML, or JSON written in order),
// or the version key and value anywhere (JSON whose keys a framework
// sorted, which puts "info" first).
var openAPIMarker = regexp.MustCompile(`(?m)^\s*\{?\s*"?(?:openapi|swagger)"?\s*:|"(?:openapi|swagger)"\s*:\s*"[23]\.`)

// OpenAPI reads the OpenAPI (Swagger) documents among the collected
// responses, such as one discovery.files found at /openapi.json, and makes
// their operations injection points, so the injection checks test an API
// no page links to. Documents given with --openapi are read for the target
// (whatever servers they name). When the scan allows probes, it also follows Swagger UI
// pages to the documents they show (swaggerUISpecs).
type OpenAPI struct{}

func (OpenAPI) Meta() engine.Meta {
	return engine.Meta{
		ID:   "discovery.openapi",
		Name: "OpenAPI operations",
		Description: "Turns the GET and POST operations of OpenAPI and Swagger documents found during the scan " +
			"(including those Swagger UI pages show) into injection points.",
		Phase:         engine.PhaseAnalysis, // after the files probes and the crawl; before the injection checks
		Intrusiveness: engine.Passive,
		Escalates:     []engine.Escalation{{Level: engine.Safe, Adds: "Follows Swagger UI pages to the API documents they show."}},
		Tags:          []string{"discovery", "api"},
		Observes:      []string{"openapi"},
	}
}

func (OpenAPI) Run(ctx context.Context, env *engine.Env) error {
	for _, d := range env.Settings.APIDocs {
		doc, err := apidesc.ParseOpenAPIAt(env.Target, d.Body)
		switch {
		case err != nil:
			return fmt.Errorf("--openapi %s: %w", d.Source, err)
		case doc == nil:
			return fmt.Errorf("--openapi %s: not an OpenAPI 3 or Swagger 2.0 document", d.Source)
		}
		record(env, d.Source, doc)
	}
	seen := map[string]bool{}
	pages := facts.SortedPages(env.KB)
	if env.Allows(engine.Safe) {
		pages = append(pages, swaggerUISpecs(ctx, env, pages)...)
	}
	for _, ex := range pages {
		if err := ctx.Err(); err != nil {
			return err
		}
		u := ex.Request.URL
		key := u.Scheme + "://" + u.Host + u.Path
		if seen[key] || ex.Response.StatusCode != 200 || ex.Truncated || !openAPIMarker.Match(ex.Body) {
			continue
		}
		seen[key] = true
		body := ex.Body
		// A documentation page with the document in its script (Stoplight
		// Elements' apiDescriptionDocument = {"spec": {"openapi": ...}},
		// Kimai's /api/doc; Redoc's spec): the document alone.
		if isHTMLPage(ex) {
			doc := inlineSpec(body)
			if doc == nil {
				continue
			}
			body = doc
		}
		doc, err := apidesc.ParseOpenAPI(u, body)
		if err != nil {
			env.Note(fmt.Sprintf("the API description at %s could not be read: %v", u, err))
			continue
		}
		if doc != nil {
			record(env, u.String(), doc)
		}
	}
	return nil
}

// record adds a document's points and records it as an observation.
func record(env *engine.Env, source string, doc *apidesc.OpenAPI) {
	added := facts.AddPoints(env, doc.Points...)
	engine.Append(env.KB, facts.APIOperations, doc.Ops...)
	data := map[string]string{
		"version": doc.Version, "base": doc.Base.String(), "operations": strconv.Itoa(doc.Operations),
		"tested": strconv.Itoa(doc.Tested), "points": strconv.Itoa(added),
	}
	if held := len(doc.Points) - added; held > 0 {
		data["held_points"] = strconv.Itoa(held) // look destructive; see the check's note
	}
	if doc.Placeholder != "" {
		data["placeholder_server"] = doc.Placeholder
	}
	if len(doc.Skipped) > 0 {
		var why []string
		for reason, n := range doc.Skipped {
			why = append(why, fmt.Sprintf("%s: %d", reason, n))
		}
		sort.Strings(why)
		data["skipped"] = strings.Join(why, "; ")
	}
	env.Observe(finding.Observation{Kind: "openapi", Subject: source, Value: doc.Title, Data: data})
}

// maxSwaggerFetches bounds the requests made following Swagger UI pages.
const maxSwaggerFetches = 8

var (
	swaggerUI      = regexp.MustCompile(`swagger-ui`)
	swaggerURL     = regexp.MustCompile(`\burl\s*:\s*["']([^"']+)["']|\bdata-(?:source|url|spec-?url)=["']([^"']+)["']`) // config, or the mount element's attribute (Gitea's data-source)
	swaggerConfig  = regexp.MustCompile(`\bconfigUrl\s*:\s*["']([^"']+)["']`)
	swaggerInitJS  = regexp.MustCompile(`src=["']([^"']*swagger-(?:initializer|ui-init)\.js)["']`)
	swaggerDefault = "/v3/api-docs/swagger-config" // springdoc
)

// swaggerUISpecs follows the Swagger UI pages among pages to the documents
// they show: the url (or urls) in the page's configuration, its
// swagger-initializer.js, or a springdoc swagger-config. Only documents on
// the target's host are fetched.
func swaggerUISpecs(ctx context.Context, env *engine.Env, pages []*httpx.Exchange) []*httpx.Exchange {
	fetches := 0
	fetched := map[string]bool{}
	get := func(u *url.URL) *httpx.Exchange {
		if u == nil || !strings.EqualFold(u.Host, env.Target.Host) || fetched[u.String()] || fetches >= maxSwaggerFetches {
			return nil
		}
		fetched[u.String()] = true
		fetches++
		ex, err := env.HTTP.Get(ctx, u.String())
		if err != nil || ex.Response.StatusCode != 200 {
			return nil
		}
		return ex
	}
	resolve := func(base *url.URL, ref string) *url.URL {
		u, err := base.Parse(ref)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return nil
		}
		return u
	}
	var specs []*httpx.Exchange
	addSpecs := func(base *url.URL, body []byte) {
		for _, m := range swaggerURL.FindAllSubmatch(body, 10) {
			if ex := get(resolve(base, string(m[1])+string(m[2]))); ex != nil && openAPIMarker.Match(ex.Body) {
				specs = append(specs, ex)
			}
		}
	}
	for _, page := range pages {
		if !swaggerUI.Match(page.Body) || !isHTMLPage(page) {
			continue
		}
		base := page.Request.URL
		addSpecs(base, page.Body)
		if m := swaggerInitJS.FindSubmatch(page.Body); m != nil {
			if js := get(resolve(base, string(m[1]))); js != nil {
				addSpecs(js.Request.URL, js.Body)
				// swagger-ui-express puts the document itself in the
				// script ("swaggerDoc": {...}).
				if doc := embeddedSpec(js.Body); doc != nil {
					c := *js
					c.Body = doc
					specs = append(specs, &c)
				}
			}
		}
		cfg := swaggerDefault
		if m := swaggerConfig.FindSubmatch(page.Body); m != nil {
			cfg = string(m[1])
		}
		if c := get(resolve(base, cfg)); c != nil {
			addSpecs(c.Request.URL, bytes.ReplaceAll(c.Body, []byte(`"url":`), []byte(`url:`)))
		}
	}
	return specs
}

func isHTMLPage(ex *httpx.Exchange) bool {
	return strings.Contains(strings.ToLower(ex.Response.Header.Get("Content-Type")), "html")
}

// embeddedSpec returns the JSON object after "swaggerDoc": in a Swagger UI
// init script, or nil.
func embeddedSpec(js []byte) []byte {
	i := bytes.Index(js, []byte(`"swaggerDoc"`))
	if i < 0 {
		return nil
	}
	start := bytes.IndexByte(js[i:], '{')
	if start < 0 {
		return nil
	}
	start += i
	depth, inString, escaped := 0, false, false
	for j := start; j < len(js); j++ {
		c := js[j]
		switch {
		case escaped:
			escaped = false
		case c == '\\' && inString:
			escaped = true
		case c == '"':
			inString = !inString
		case inString:
		case c == '{':
			depth++
		case c == '}':
			depth--
			if depth == 0 {
				doc := js[start : j+1]
				if openAPIMarker.Match(doc) {
					return doc
				}
				return nil
			}
		}
	}
	return nil
}

// inlineSpec returns an OpenAPI or Swagger document a page's script holds
// as a JSON object (one that starts with its "openapi" or "swagger" key and
// has "paths"), or nil.
func inlineSpec(page []byte) []byte {
	for _, key := range []string{`"openapi"`, `"swagger"`} {
		for from := 0; from < len(page); {
			i := bytes.Index(page[from:], []byte(key))
			if i < 0 {
				break
			}
			i += from
			from = i + len(key)
			j := i - 1
			for j >= 0 && (page[j] == ' ' || page[j] == '\t' || page[j] == '\n' || page[j] == '\r') {
				j--
			}
			if j < 0 || page[j] != '{' {
				continue
			}
			if doc := objectAt(page, j); doc != nil && json.Valid(doc) && bytes.Contains(doc, []byte(`"paths"`)) {
				return doc
			}
		}
	}
	return nil
}

// objectAt returns the JSON object that starts at b[start] ('{'), by its
// braces (outside strings), or nil when it doesn't end.
func objectAt(b []byte, start int) []byte {
	depth, inString, escaped := 0, false, false
	for j := start; j < len(b); j++ {
		c := b[j]
		switch {
		case escaped:
			escaped = false
		case c == '\\' && inString:
			escaped = true
		case c == '"':
			inString = !inString
		case inString:
		case c == '{':
			depth++
		case c == '}':
			depth--
			if depth == 0 {
				return b[start : j+1]
			}
		}
	}
	return nil
}
