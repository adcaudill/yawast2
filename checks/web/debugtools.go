package web

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(DebugTools{}) }

const (
	ruleDebugLog      = "http.debug.log-headers"
	ruleDebugToolbar  = "http.debug.toolbar"
	ruleDebugReadable = "http.debug.data-readable"
	ruleSymfonyProf   = "app.symfony.profiler"
)

// DebugTools finds debug output and debug tooling in the responses the
// scan collected:
//
//   - debug logs sent in headers: ChromeLogger (X-ChromeLogger-Data,
//     X-ChromePhp-Data: base64 JSON) and FirePHP's Wildfire protocol
//     (X-Wf-*, sent only to a client announcing FirePHP: the target is
//     asked once with X-FirePHP-Version), decoded, with a short excerpt
//     kept;
//   - debug toolbars and profilers recording the scan's requests: Symfony's
//     profiler (X-Debug-Token), Clockwork (X-Clockwork-Id), PHP DebugBar
//     and Laravel Debugbar (phpdebugbar-id, or the toolbar in a page),
//     MiniProfiler (X-MiniProfiler-Ids), and Django Debug Toolbar (in a
//     page).
//
// Where a tool gives the ID of the request's stored record, one GET checks
// whether that record can be read: the tool's whole store (every request,
// with its cookies, SQL, and configuration) then can. Each tool is reported
// once.
type DebugTools struct{}

func (DebugTools) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.debug",
		Name: "Debug output and tools",
		Description: "Finds debug logs in response headers (ChromeLogger, FirePHP), and debug toolbars and profilers " +
			"(Symfony, Clockwork, PHP DebugBar, MiniProfiler, Django Debug Toolbar), and checks whether the request " +
			"data they store can be read.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"debug", "headers", "disclosure"},
		Rules:         []string{ruleDebugLog, ruleDebugToolbar, ruleDebugReadable, ruleSymfonyProf},
	}
}

// debugSighting is a tool seen in a response, and where its stored record
// for that request can be read ("" when the tool gives no way).
type debugSighting struct {
	tool, sign string
	record     string
	ex         *httpx.Exchange
}

var (
	// PHP DebugBar's toolbar, and the ID of the request it shows.
	debugBarPage = regexp.MustCompile(`new PhpDebugBar\.DebugBar\(|phpdebugbar\.addDataSet\(`)
	debugBarID   = regexp.MustCompile(`phpdebugbar\.addDataSet\([^;]*?,\s*"([0-9A-Za-z]{6,64})"`)
	// Django Debug Toolbar, and its store ID and panel URL.
	djdtPage     = regexp.MustCompile(`<div[^>]+id="djDebug"`)
	djdtStore    = regexp.MustCompile(`data-store-id="([0-9a-f]{6,64})"`)
	djdtPanelURL = regexp.MustCompile(`data-render-panel-url="([^"]+)"`)
	// MiniProfiler's IDs, in its header (a JSON array, or a list).
	miniProfilerID = regexp.MustCompile(`[0-9A-Za-z-]{8,64}`)
	safeID         = regexp.MustCompile(`^[0-9A-Za-z-]{6,64}$`)
)

func (DebugTools) Run(ctx context.Context, env *engine.Env) error {
	logged := map[string]bool{}
	sightings := map[string]*debugSighting{}
	see := func(s *debugSighting) {
		if old := sightings[s.tool]; old == nil || (old.record == "" && s.record != "") {
			sightings[s.tool] = s
		}
	}
	for _, ex := range pages(env) {
		h := ex.Response.Header
		// Debug logs in headers.
		for _, name := range []string{"X-ChromeLogger-Data", "X-ChromePhp-Data"} {
			if v := h.Get(name); v != "" && !logged["ChromeLogger"] {
				if n, excerpt, ok := chromeLogger(v); ok {
					logged["ChromeLogger"] = true
					emitDebugLog(env, ex, "ChromeLogger", name, n, excerpt)
				}
			}
		}
		if h.Get("X-Wf-Protocol-1") != "" && !logged["FirePHP"] {
			if n, excerpt := firePHP(h); n > 0 {
				logged["FirePHP"] = true
				emitDebugLog(env, ex, "FirePHP", "X-Wf-Protocol-1", n, excerpt)
			}
		}

		// Toolbars and profilers.
		origin := &url.URL{Scheme: ex.Request.URL.Scheme, Host: ex.Request.URL.Host}
		if tok := h.Get("X-Debug-Token"); safeID.MatchString(tok) {
			rec := origin.ResolveReference(&url.URL{Path: "/_profiler/" + tok}).String()
			if link := h.Get("X-Debug-Token-Link"); link != "" {
				if lu, err := ex.Request.URL.Parse(link); err == nil && strings.EqualFold(lu.Host, ex.Request.URL.Host) {
					rec = lu.String()
				}
			}
			see(&debugSighting{tool: "Symfony profiler", sign: "X-Debug-Token: " + tok, record: rec, ex: ex})
		}
		if id := h.Get("X-Clockwork-Id"); safeID.MatchString(strings.ReplaceAll(id, "-", "")) || safeID.MatchString(id) {
			p := h.Get("X-Clockwork-Path")
			if p == "" || !strings.HasPrefix(p, "/") {
				p = "/__clockwork/"
			}
			see(&debugSighting{tool: "Clockwork", sign: "X-Clockwork-Id: " + id,
				record: origin.ResolveReference(&url.URL{Path: strings.TrimSuffix(p, "/") + "/" + id}).String(), ex: ex})
		}
		if id := h.Get("Phpdebugbar-Id"); safeID.MatchString(id) {
			see(&debugSighting{tool: "PHP DebugBar", sign: "phpdebugbar-id: " + id, record: debugBarRecord(origin, id), ex: ex})
		}
		if ids := h.Get("X-MiniProfiler-Ids"); ids != "" {
			if id := miniProfilerID.FindString(ids); id != "" {
				u := origin.ResolveReference(&url.URL{Path: "/mini-profiler-resources/results"})
				u.RawQuery = url.Values{"id": {id}, "popup": {"1"}}.Encode()
				see(&debugSighting{tool: "MiniProfiler", sign: "X-MiniProfiler-Ids: " + ids, record: u.String(), ex: ex})
			}
		}
		if isHTML(ex) {
			body := string(ex.Body)
			if debugBarPage.MatchString(body) {
				s := &debugSighting{tool: "PHP DebugBar", sign: "the DebugBar toolbar in the page", ex: ex}
				if m := debugBarID.FindStringSubmatch(body); m != nil {
					s.record = debugBarRecord(origin, m[1])
				}
				see(s)
			}
			if djdtPage.MatchString(body) {
				s := &debugSighting{tool: "Django Debug Toolbar", sign: "the djDebug toolbar in the page", ex: ex}
				if st, pu := djdtStore.FindStringSubmatch(body), djdtPanelURL.FindStringSubmatch(body); st != nil && pu != nil {
					if u, err := ex.Request.URL.Parse(strings.ReplaceAll(pu[1], "&amp;", "&")); err == nil && strings.EqualFold(u.Host, ex.Request.URL.Host) {
						q := u.Query()
						q.Set("store_id", st[1])
						q.Set("panel_id", "SettingsPanel")
						u.RawQuery = q.Encode()
						s.record = u.String()
					}
				}
				see(s)
			}
		}
	}

	// FirePHP sends its log only to clients that announce its extension:
	// one request for the target, announcing it.
	if !logged["FirePHP"] {
		if req, err := http.NewRequestWithContext(ctx, http.MethodGet, env.Target.String(), nil); err == nil {
			req.Header.Set("X-FirePHP-Version", "0.4.4")
			if ex, err := env.HTTP.Do(req); err == nil && ex.Response.Header.Get("X-Wf-Protocol-1") != "" {
				if n, excerpt := firePHP(ex.Response.Header); n > 0 {
					emitDebugLog(env, ex, "FirePHP", "X-Wf-Protocol-1 (to a client announcing FirePHP)", n, excerpt)
				}
			}
		}
	}

	tools := make([]string, 0, len(sightings))
	for t := range sightings {
		tools = append(tools, t)
	}
	sort.Strings(tools)
	for _, t := range tools {
		if err := ctx.Err(); err != nil {
			return err
		}
		s := sightings[t]
		if s.record != "" {
			if rec := readRecord(ctx, env, s); rec != nil {
				rule := ruleDebugReadable
				if s.tool == "Symfony profiler" {
					rule = ruleSymfonyProf
				}
				ev := rec.Evidence()
				ev.Highlight = s.sign
				ev.Data = map[string]string{"tool": s.tool, "sign": s.sign, "record": s.record, "seen_on": s.ex.Request.URL.String(),
					"how": "the record the tool stored for one of the scan's requests was read by the ID its response gave"}
				env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain,
					Location: finding.Location{URL: s.record, Method: http.MethodGet}, Key: s.tool, Evidence: ev})
				continue
			}
		}
		ev := s.ex.Evidence()
		ev.Highlight = s.sign
		ev.Data = map[string]string{"tool": s.tool, "sign": s.sign}
		if s.record != "" {
			ev.Data["record"] = s.record
			ev.Data["record_readable"] = "no"
		}
		env.Emit(finding.Finding{RuleID: ruleDebugToolbar, Confidence: finding.ConfidenceCertain,
			Location: location(s.ex), Key: s.tool, Evidence: ev})
	}
	return nil
}

func debugBarRecord(origin *url.URL, id string) string {
	u := origin.ResolveReference(&url.URL{Path: "/_debugbar/open"})
	u.RawQuery = url.Values{"op": {"get"}, "id": {id}}.Encode()
	return u.String()
}

// recordShows are what each tool's stored record holds when it's served.
var recordShows = map[string]*regexp.Regexp{
	"Symfony profiler":     regexp.MustCompile(`<title>[^<]*Symfony Profiler|class="sf-toolbar|id="collector-content"`),
	"Clockwork":            regexp.MustCompile(`"(?:responseStatus|controller|databaseQueries|requestTime)"\s*:`),
	"PHP DebugBar":         regexp.MustCompile(`"__meta"\s*:\s*\{`),
	"MiniProfiler":         regexp.MustCompile(`(?i)"Root"\s*:|class="mp-result|MiniProfiler`),
	"Django Debug Toolbar": regexp.MustCompile(`"content"\s*:`),
}

// readRecord fetches the tool's stored record for the scan's request, and
// returns it when it holds what the tool stores.
func readRecord(ctx context.Context, env *engine.Env, s *debugSighting) *httpx.Exchange {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.record, nil)
	if err != nil {
		return nil
	}
	if s.tool == "PHP DebugBar" || s.tool == "Django Debug Toolbar" {
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
	}
	ex, err := env.HTTP.Do(req)
	if err != nil || ex.Response.StatusCode != http.StatusOK {
		return nil
	}
	if re := recordShows[s.tool]; re != nil && re.Match(ex.Body) {
		return ex
	}
	return nil
}

// emitDebugLog reports a debug log sent in headers.
func emitDebugLog(env *engine.Env, ex *httpx.Exchange, tool, header string, entries int, excerpt string) {
	ev := ex.Evidence()
	ev.Highlight = header
	ev.Data = map[string]string{"tool": tool, "header": header, "entries": strconv.Itoa(entries), "excerpt": excerpt}
	env.Emit(finding.Finding{RuleID: ruleDebugLog, Confidence: finding.ConfidenceCertain, Location: location(ex),
		Key: tool, Evidence: ev})
}

// maxExcerpt bounds the part of a debug log the evidence keeps.
const maxExcerpt = 200

func excerptOf(s string) string {
	if len(s) > maxExcerpt {
		return s[:maxExcerpt] + "..."
	}
	return s
}

// chromeLogger decodes a ChromeLogger header (base64 of JSON with rows of
// log entries): how many, and the first.
func chromeLogger(v string) (int, string, bool) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v))
	if err != nil {
		if b, err = base64.RawStdEncoding.DecodeString(strings.TrimSpace(v)); err != nil {
			return 0, "", false
		}
	}
	var doc struct {
		Version string            `json:"version"`
		Rows    []json.RawMessage `json:"rows"`
	}
	if json.Unmarshal(b, &doc) != nil || doc.Rows == nil {
		return 0, "", false
	}
	excerpt := ""
	if len(doc.Rows) > 0 {
		excerpt = excerptOf(string(doc.Rows[0]))
	}
	return len(doc.Rows), excerpt, true
}

// firePHP reads FirePHP's Wildfire headers (X-Wf-1-1-1-<n>: <length>|<json>|):
// how many messages, and the first.
func firePHP(h http.Header) (int, string) {
	var keys []string
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-wf-1-1-1-") {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		a, _ := strconv.Atoi(keys[i][strings.LastIndex(keys[i], "-")+1:])
		b, _ := strconv.Atoi(keys[j][strings.LastIndex(keys[j], "-")+1:])
		return a < b
	})
	if len(keys) == 0 {
		return 0, ""
	}
	first := h.Get(keys[0])
	if _, msg, ok := strings.Cut(first, "|"); ok {
		first = strings.TrimSuffix(msg, "|")
	}
	return len(keys), excerptOf(fmt.Sprint(first))
}
