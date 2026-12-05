package web

import (
	"context"
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(SourceMaps{}) }

const ruleSourceMap = "js.source-map"

// maxSourceMapFetches bounds the source maps requested.
const maxSourceMapFetches = 50

// sourceMappingURL is the comment that names a script's source map (the
// last one counts; //@ is the old form).
var sourceMappingURL = regexp.MustCompile(`(?m)//[#@]\s*sourceMappingURL=(\S+)\s*$`)

// SourceMaps looks for the source maps of the site's scripts: named by a
// sourceMappingURL comment or a SourceMap header, or, for scripts that name
// none, at the script's URL plus ".map", where build tools put them. A
// source map gives the original file names and, usually, the original
// source with its comments. Maps found are added to facts.Scripts, so the
// final-phase secret search reads the original source too.
type SourceMaps struct{}

func (SourceMaps) Meta() engine.Meta {
	return engine.Meta{
		ID:   "js.source-maps",
		Name: "Source maps",
		Description: "Requests the source maps of the site's scripts (named by the script, or at the script's URL " +
			"plus .map) and reports those that are published.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"javascript", "disclosure"},
		Rules:         []string{ruleSourceMap},
	}
}

type sourceMap struct {
	Version        int       `json:"version"`
	Sources        []string  `json:"sources"`
	SourcesContent []*string `json:"sourcesContent"`
	Mappings       *string   `json:"mappings"`
}

func (SourceMaps) Run(ctx context.Context, env *engine.Env) error {
	var found []*httpx.Exchange
	var first *sourceMap
	var how []string
	seen := map[string]bool{}
	fetches := 0
	for _, script := range engine.Slice(env.KB, facts.Scripts) {
		if err := ctx.Err(); err != nil {
			return err
		}
		mapURL, origin := mapLocation(script)
		if mapURL == nil || seen[mapURL.String()] || !sameHost(mapURL, env.Target) || fetches >= maxSourceMapFetches {
			continue
		}
		seen[mapURL.String()] = true
		fetches++
		ex, err := env.HTTP.Get(ctx, mapURL.String())
		if err != nil || ex.Response.StatusCode != 200 {
			continue
		}
		var m sourceMap
		if json.Unmarshal(ex.Body, &m) != nil || m.Version != 3 || len(m.Sources) == 0 || m.Mappings == nil {
			continue
		}
		if first == nil {
			first = &m
		}
		found = append(found, ex)
		how = append(how, origin)
	}
	if len(found) == 0 {
		return nil
	}
	engine.Append(env.KB, facts.Scripts, found...)
	withSource := 0
	for _, c := range first.SourcesContent {
		if c != nil && *c != "" {
			withSource++
		}
	}
	ev := found[0].Evidence()
	ev.Response.Body = "" // the original source; the data summarizes it
	ev.Data = map[string]string{
		"maps": strconv.Itoa(len(found)), "found_by": how[0],
		"sources": strconv.Itoa(len(first.Sources)), "sources_with_content": strconv.Itoa(withSource),
		"example_sources": strings.Join(first.Sources[:min(5, len(first.Sources))], ", "),
	}
	if len(found) > 1 {
		var others []string
		for _, ex := range found[1:min(11, len(found))] {
			others = append(others, ex.Request.URL.String())
		}
		ev.Data["also_at"] = strings.Join(others, ", ")
	}
	env.Emit(finding.Finding{RuleID: ruleSourceMap, Confidence: finding.ConfidenceCertain, Location: location(found[0]), Evidence: ev})
	return nil
}

// mapLocation returns where a script's source map should be, and how that
// is known: "comment", "header", or "guessed" (the script's URL plus .map).
// Inline (data:) maps are not separate files, and are left out.
func mapLocation(script *httpx.Exchange) (*url.URL, string) {
	ref, origin := "", ""
	for _, h := range []string{"SourceMap", "X-SourceMap"} {
		if v := strings.TrimSpace(script.Response.Header.Get(h)); v != "" {
			ref, origin = v, "header"
		}
	}
	if ref == "" {
		if all := sourceMappingURL.FindAllSubmatch(script.Body, -1); len(all) > 0 {
			ref, origin = string(all[len(all)-1][1]), "comment"
		}
	}
	if strings.HasPrefix(strings.ToLower(ref), "data:") {
		return nil, ""
	}
	if ref == "" {
		if !strings.HasSuffix(strings.ToLower(script.Request.URL.Path), ".js") {
			return nil, ""
		}
		u := *script.Request.URL
		u.Path += ".map"
		u.RawPath, u.RawQuery, u.Fragment = "", "", ""
		return &u, "guessed"
	}
	u, err := script.Request.URL.Parse(ref)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, ""
	}
	return u, origin
}
