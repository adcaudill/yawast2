package discovery

import (
	"context"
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
	"github.com/adcaudill/yawast2/internal/jsapi"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(ScriptAPI{}) }

// ScriptAPI reads the site's scripts for the API calls their code makes,
// and fetches those that only read, so the checks see endpoints that no
// page links to and no render calls: what a button, a settings screen, or
// an administrator's view calls (Mattermost's /api/v4/config, Nextcloud's
// /ocs/v2.php/cloud/users/details, OpenProject's /api/v3/roles).
//
// The scripts are those the crawled pages load and the rendered pages
// loaded, and the chunks they load later (a webpack chunk map, an ES
// build's imports), within bounds. jsapi.Extract reads each call's path
// and method from the code that builds it. The GETs not already fetched
// are fetched, signed in, with what the code fills in at run time (an id)
// taken from the pages the scan saw on the same route; what answers as a
// page of its own (not an error, not the not-found page, not the app's
// shell) joins the scan's pages: the passive checks read it, the injection
// checks test its parameters, and auth.anonymous-access fetches it without
// the session. Calls that write (POST, PUT, PATCH, DELETE) are listed, not
// sent; a GET whose path says it changes something isn't sent either.
type ScriptAPI struct{}

func (ScriptAPI) Meta() engine.Meta {
	return engine.Meta{
		ID:   "discovery.script-api",
		Name: "API calls in scripts",
		Description: "Reads the site's scripts, and the chunks they load later, for the API calls their code builds (each call's path and " +
			"method), and fetches those that only read, signed in: the endpoints a button, a settings screen, or a role calls, " +
			"which no page links to. Calls that write are listed, not sent.",
		Phase:         engine.PhaseAnalysis,
		Leads:         true, // the analysis checks read the pages it adds
		After:         []string{"discovery.render"},
		Intrusiveness: engine.Safe,
		Tags:          []string{"discovery"},
		Observes:      []string{"api.script-calls"},
	}
}

// Bounds: the scripts read (the pages' own, then their chunks), the bytes
// read in all and from one, the GETs fetched, and the calls listed.
const (
	maxEntryScripts     = 150
	maxScriptFiles      = 400
	maxScriptBytes      = 64 << 20
	maxScriptFile       = 12 << 20
	maxScriptProbes     = 200
	maxScriptCandidates = 2000
	maxScriptCallList   = 300
	maxChunkMisses      = 8
	maxGuessMisses      = 8
)

// scriptAction marks a path that names an action, which a GET from a
// script may do (LiteLLM's /search_tools/test_connection, /cache/flushall;
// OpenProject's /notifications/read_ian): stricter than the safety filter,
// as these are calls the code makes, not links the site shows. They are
// listed, not sent.
var scriptAction = regexp.MustCompile(`(?i)(?:^|[/_.-])(?:test\w*|flush\w*|reset|ack|acknowledge|sync|run|exec\w*|trigger|send|invite|import|export|purge|clear|rebuild|reindex|reload|restart|start|stop|approve|reject|confirm|read|mark\w*|subscribe|unsubscribe|follow|unfollow|toggle|enable|disable|install|upgrade|migrate|generate|regenerate|rotate|\w*token\w*|verify|retry|refresh|apply|accept|decline|archive|unarchive|move|copy|backup|restore|seed|ping|wake|notify|check\w*)(?:$|[/_.-])`)

// scriptExt marks a script's path.
var scriptExt = regexp.MustCompile(`(?i)\.m?js$`)

func (ScriptAPI) Run(ctx context.Context, env *engine.Env) error {
	if env.Target.Scheme != "http" && env.Target.Scheme != "https" {
		return nil
	}
	bodies := readScripts(ctx, env)
	calls := jsapi.Extract(bodies)
	if len(calls) == 0 {
		env.Log.Debug("script API calls: none", "scripts", len(bodies))
		return nil
	}
	known := knownPaths(env)
	ids := newIDIndex(known)
	type probe struct {
		call jsapi.Call
		u    *url.URL
	}
	var probes []probe
	for _, c := range calls {
		if c.Method != http.MethodGet || len(probes) >= maxScriptCandidates {
			continue
		}
		if known.matches(c.Path) {
			continue
		}
		p, ok := ids.fill(c.Path)
		if !ok {
			continue
		}
		u, err := env.Target.Parse(p)
		if err != nil || !facts.UnderTarget(env, u) || staticExt.MatchString(u.Path) {
			continue
		}
		if inject.HazardOf(http.MethodGet, u, inject.Signals{}).Found() || scriptAction.MatchString(u.Path) {
			continue
		}
		probes = append(probes, probe{c, u})
	}
	// Fewer unknowns first: /api/v4/config before /api/v4/users/{p}/status.
	sort.SliceStable(probes, func(i, j int) bool {
		return strings.Count(probes[i].call.Path, jsapi.P) < strings.Count(probes[j].call.Path, jsapi.P)
	})
	nf := &notFound{env: env}
	ajax := appHeaders(env)
	status := map[string]int{}
	var pages []*httpx.Exchange
	var linked []string
	// A base guessed for paths the code builds on one set at run time:
	// given up once it has missed maxGuessMisses times without a hit.
	hits, misses := map[string]int{}, map[string]int{}
	for _, pr := range probes {
		if ctx.Err() != nil {
			break
		}
		if g := pr.call.Guess; g != "" && hits[g] == 0 && misses[g] >= maxGuessMisses {
			continue
		}
		if len(status) >= maxScriptProbes {
			break
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, pr.u.String(), nil)
		if err != nil {
			continue
		}
		for k, v := range ajax {
			req.Header.Set(k, v)
		}
		if strings.Contains(pr.u.Path, "/ocs/") && req.Header.Get("OCS-APIRequest") == "" {
			req.Header.Set("OCS-APIRequest", "true")
		}
		ex, err := env.HTTP.Do(req)
		if err != nil {
			continue
		}
		status[pr.call.Path] = ex.Response.StatusCode
		if ex.Response.StatusCode < 200 || ex.Response.StatusCode >= 300 || len(ex.Body) == 0 || missing(ctx, nf, pr.u, ex) {
			misses[pr.call.Guess]++
			continue
		}
		hits[pr.call.Guess]++
		pages = append(pages, ex)
		linked = append(linked, pr.u.Path)
	}
	engine.Append(env.KB, facts.Pages, pages...)
	engine.Append(env.KB, facts.LinkedPaths, linked...)
	items := make([]string, 0, min(len(calls), maxScriptCallList))
	for _, c := range calls {
		if len(items) == maxScriptCallList {
			break
		}
		item := c.Method + " " + c.Path
		if s, ok := status[c.Path]; ok && c.Method == http.MethodGet {
			item += " (" + strconv.Itoa(s) + ")"
		}
		items = append(items, item)
	}
	env.Observe(finding.Observation{Kind: "api.script-calls", Subject: env.Target.String(),
		Value: strconv.Itoa(len(calls)) + " calls, " + strconv.Itoa(len(pages)) + " fetched", Items: items,
		Data: map[string]string{"scripts": strconv.Itoa(len(bodies)), "calls": strconv.Itoa(len(calls)),
			"probed": strconv.Itoa(len(status)), "fetched": strconv.Itoa(len(pages))}})
	env.Log.Debug("script API calls", "scripts", len(bodies), "calls", len(calls), "probed", len(status), "fetched", len(pages))
	return nil
}

// readScripts fetches the site's scripts: those the crawled pages name and
// the rendered pages loaded, then the chunks and modules they load, by
// path (Nextcloud names one script with many ?v= versions), within bounds.
func readScripts(ctx context.Context, env *engine.Env) [][]byte {
	seen := map[string]bool{}
	var queue []*url.URL
	add := func(u *url.URL) {
		if u == nil || !strings.EqualFold(u.Host, env.Target.Host) || seen[u.Path] {
			return
		}
		seen[u.Path] = true
		queue = append(queue, u)
	}
	for _, ex := range facts.SortedPages(env.KB) {
		if len(queue) >= maxEntryScripts {
			break
		}
		if isHTML(ex) {
			for _, u := range shellScripts(ex.Request.URL, ex.Body) {
				add(u)
			}
		}
	}
	for _, f := range engine.Slice(env.KB, facts.LoadedFiles) {
		if len(queue) >= maxEntryScripts {
			break
		}
		if u, err := url.Parse(f); err == nil && scriptExt.MatchString(u.Path) {
			add(u)
		}
	}
	var bodies [][]byte
	total, misses := 0, 0
	get := func(u *url.URL) *httpx.Exchange {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil
		}
		ex, err := env.HTTP.DoWithLimit(req, maxScriptFile)
		if err != nil || ex.Response.StatusCode != http.StatusOK || len(ex.Body) == 0 || looksHTML(ex.Body) {
			return nil
		}
		return ex
	}
	for i := 0; i < len(queue) && len(bodies) < maxScriptFiles && total < maxScriptBytes && ctx.Err() == nil; i++ {
		u := queue[i]
		ex := get(u)
		if ex == nil {
			continue
		}
		bodies = append(bodies, ex.Body)
		total += len(ex.Body)
		maps, imports := jsapi.Chunks(ex.Body, u)
		for _, m := range imports {
			add(m)
		}
		for _, cm := range maps {
			if len(cm.IDs) == 0 || misses >= maxChunkMisses {
				continue
			}
			// The form the map's file names take: the first chunk's, tried
			// in each form until one answers as a script.
			form := -1
			for f := range cm.Forms(0) {
				cu := cm.URL(0, f)
				if cu == nil || seen[cu.Path] {
					continue
				}
				if cx := get(cu); cx != nil {
					seen[cu.Path] = true
					bodies = append(bodies, cx.Body)
					total += len(cx.Body)
					form = f
					break
				}
			}
			if form < 0 {
				misses++
				continue
			}
			for k := 1; k < len(cm.IDs); k++ {
				add(cm.URL(k, form))
			}
		}
	}
	return bodies
}

// looksHTML reports a body that is a page, not a script (an app's shell,
// served for any path).
func looksHTML(b []byte) bool {
	s := strings.TrimSpace(string(b[:min(len(b), 256)]))
	return strings.HasPrefix(s, "<")
}

// pathSet is the paths the scan already has: its pages, the requests the
// rendered pages made, and the paths pages link to.
type pathSet map[string]bool

func knownPaths(env *engine.Env) pathSet {
	s := pathSet{}
	for _, ex := range facts.SortedPages(env.KB) {
		s[strings.TrimSuffix(ex.Request.URL.Path, "/")] = true
	}
	for _, r := range engine.Slice(env.KB, facts.APIRequests) {
		if u, err := url.Parse(r.URL); err == nil {
			s[strings.TrimSuffix(u.Path, "/")] = true
		}
	}
	for _, p := range engine.Slice(env.KB, facts.LinkedPaths) {
		s[strings.TrimSuffix(p, "/")] = true
	}
	return s
}

// matches reports whether a path the scan has fits a call's (each
// placeholder one segment, or part of one).
func (s pathSet) matches(call string) bool {
	if !strings.Contains(call, jsapi.P) {
		return s[strings.TrimSuffix(call, "/")]
	}
	rx, err := regexp.Compile("^" + strings.ReplaceAll(regexp.QuoteMeta(strings.TrimSuffix(call, "/")), regexp.QuoteMeta(jsapi.P), "[^/]+") + "$")
	if err != nil {
		return false
	}
	for p := range s {
		if rx.MatchString(p) {
			return true
		}
	}
	return false
}

// idLike is a segment that is a record's id: a number, a UUID, a long
// hex or mixed token (Mattermost's 26-character ids).
var idLike = regexp.MustCompile(`^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{12,}|[a-z0-9]{20,32})$`)

// idIndex holds, by the segments before it, the ids the scan has seen in
// paths: the value a call's placeholder takes on the same route.
type idIndex map[string]map[string]int

func newIDIndex(known pathSet) idIndex {
	idx := idIndex{}
	for p := range known {
		segs := strings.Split(p, "/")
		for i := 1; i < len(segs); i++ {
			if idLike.MatchString(segs[i]) {
				k := strings.Join(segs[:i], "/")
				if idx[k] == nil {
					idx[k] = map[string]int{}
				}
				idx[k][segs[i]]++
			}
		}
	}
	return idx
}

// fill returns a call's path with each placeholder that is a whole
// segment given the id most seen after the same segments; ok is false
// when one can't be (no id seen there, or a placeholder within a segment).
func (idx idIndex) fill(call string) (string, bool) {
	if !strings.Contains(call, jsapi.P) {
		return call, true
	}
	segs := strings.Split(call, "/")
	for i, s := range segs {
		if !strings.Contains(s, jsapi.P) {
			continue
		}
		if s != jsapi.P {
			return "", false
		}
		best, n := "", 0
		for id, c := range idx[strings.Join(segs[:i], "/")] {
			if c > n || c == n && id < best {
				best, n = id, c
			}
		}
		if best == "" {
			return "", false
		}
		segs[i] = best
	}
	return strings.Join(segs, "/"), true
}

// missing reports whether ex, the answer for u, is what the site answers
// for a path beside it that doesn't exist (its not-found page, or the
// app's shell, served for any path).
func missing(ctx context.Context, nf *notFound, u *url.URL, ex *httpx.Exchange) bool {
	p := strings.TrimSuffix(u.Path, "/")
	i := strings.LastIndexByte(p, '/')
	dir, name := p[:i+1], p[i+1:]
	if dir == "" {
		dir = "/"
	}
	return nf.matches(ctx, ex, dir, name, "script-api", func(token string) string { return token })
}

// appHeader names the headers an app's scripts add to their own requests,
// which its API may require of one (Nextcloud answers 412 to a request
// without OCS-APIRequest or its requesttoken): never a credential.
var appHeader = regexp.MustCompile(`(?i)^(?:x-requested-with|ocs-apirequest|requesttoken|x-csrf-token|x-xsrf-token|x-csrftoken|x-requested-by)$`)

// appHeaders returns the headers the rendered pages' own requests to the
// site carried that its API may require, the last seen of each; or
// X-Requested-With alone, where none were captured.
func appHeaders(env *engine.Env) map[string]string {
	out := map[string]string{}
	for _, r := range engine.Slice(env.KB, facts.APIRequests) {
		u, err := url.Parse(r.URL)
		if err != nil || !strings.EqualFold(u.Host, env.Target.Host) {
			continue
		}
		for k, v := range r.Headers {
			if appHeader.MatchString(k) && v != "" {
				out[http.CanonicalHeaderKey(k)] = v
			}
		}
	}
	if _, ok := out["X-Requested-With"]; !ok {
		out["X-Requested-With"] = "XMLHttpRequest"
	}
	return out
}
