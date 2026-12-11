package apps

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(ViteExternal{}) }

const ruleViteExternal = "app.vite.cve-2026-140097"

// ViteExternal checks Vite dev servers exposed to the network for
// CVE-2026-140097 (GHSA-p4f5-76q4-ffq7): the __vite-browser-external:<id>
// virtual module writes the id from the URL into the module's code without
// escaping it, so the URL injects code. Vite trusts the code it generated:
// what the injected code imports passes the server.fs check (files outside
// the project are served), and Vite evaluates parts of it on the server (to
// read new Worker and import.meta.glob arguments), which the advisory
// turns into code execution.
//
// The check proves the injection without reading a file or evaluating
// anything. A dev server's pages load <base>@vite/client; where one does,
// the check fetches that client (it must be Vite's), then the virtual
// module /@id/__vite-browser-external:<a>`<b>, twice, with new names. A
// vulnerable server writes the id into a template literal as is,
// `Module "<a>`<b>" has been externalized...`: the backtick ends the
// literal, and what follows is code. A fixed one writes it as a string
// constant, const path = "<a>`<b>", and refers to ${path}. The module is
// only returned, never run, and is fetched by the scanner alone.
//
// Measured against Vite 6.4.5 and 8.3.6 with Rolldown 1.2.16 (vulnerable),
// and 6.4.6, 8.3.7, and 8.3.6 with Rolldown 1.2.19 (fixed: Vite 8's flaw is
// in Rolldown, and 8.3.6 accepts the fixed release, so its version alone
// doesn't say).
type ViteExternal struct{}

func (ViteExternal) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.vite-external",
		Name: "Vite dev server code injection (CVE-2026-140097)",
		Description: "On Vite dev servers, fetches the __vite-browser-external virtual module with a backtick in its " +
			"id and checks whether the id is written into the module's code unescaped: the flaw behind " +
			"CVE-2026-140097's file disclosure and code execution. Nothing is evaluated or read.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "node", "rce"},
		Rules:         []string{ruleViteExternal},
	}
}

// viteClient matches a page's reference to Vite's dev client, and its
// base: <script type="module" src="/base/@vite/client">, or an import of
// it.
var viteClient = regexp.MustCompile(`["']([^"'\s]*/)@vite/client["']`)

func (ViteExternal) Run(ctx context.Context, env *engine.Env) error {
	for _, base := range viteBases(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !isViteClient(ctx, env, base) {
			continue
		}
		if f := probeViteExternal(ctx, env, base); f != nil {
			env.Emit(*f)
			return nil
		}
	}
	return nil
}

// viteBases returns the dev servers' bases the collected pages show: the
// path before @vite/client, resolved against the page.
func viteBases(env *engine.Env) []string {
	var out []string
	seen := map[string]bool{}
	for _, ex := range facts.SortedPages(env.KB) {
		// A plugin-rsc page loads its browser entry, which loads the
		// client.
		for _, m := range append(viteClient.FindAllSubmatch(ex.Body, 4), rscEntry.FindAllSubmatch(ex.Body, 1)...) {
			u, err := ex.Request.URL.Parse(string(m[1]))
			if err != nil || !strings.EqualFold(u.Host, env.Target.Host) {
				continue
			}
			u.RawQuery, u.Fragment = "", ""
			if k := u.String(); !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
	}
	return out
}

// isViteClient reports whether base serves Vite's dev client.
func isViteClient(ctx context.Context, env *engine.Env, base string) bool {
	ex, err := env.HTTP.Get(ctx, base+"@vite/client")
	if err != nil || ex.Response.StatusCode != http.StatusOK {
		return false
	}
	b := string(ex.Body)
	return strings.Contains(b, "[vite]") && (strings.Contains(b, "createHotContext") || strings.Contains(b, "vite-hmr"))
}

// probeViteExternal fetches the virtual module twice with a backtick in
// its id, and reports the server if both times the id is written into the
// module's code unescaped.
func probeViteExternal(ctx context.Context, env *engine.Env, base string) *finding.Finding {
	var first *httpx.Exchange
	var payload string
	for range 2 {
		a, b := "yw"+strings.ToLower(inject.Letters(8)), "yw"+strings.ToLower(inject.Letters(8))
		ex, err := env.HTTP.Get(ctx, base+"@id/__vite-browser-external:"+a+"%60"+b)
		if err != nil || ex.Response.StatusCode != http.StatusOK || !strings.Contains(string(ex.Body), `Module "`+a+"`"+b) {
			return nil
		}
		if first == nil {
			first, payload = ex, a+"`"+b
		}
	}
	ev := first.Evidence()
	ev.Payload = payload
	ev.Highlight = `Module "` + payload
	ev.Data = map[string]string{
		"module": "__vite-browser-external:" + payload,
		"shown": "the id's backtick is written into the module's template literal as is, ending it: the URL " +
			"writes code into a module Vite trusts (fixed versions write it as an escaped string)",
	}
	return &finding.Finding{RuleID: ruleViteExternal, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: base + "@id/__vite-browser-external:", Method: http.MethodGet}, Evidence: ev}
}

func init() { engine.Register(ViteFiles{}) }

const (
	ruleViteWSRead   = "app.vite.cve-2026-39363"
	ruleViteDenyRead = "app.vite.cve-2026-39364"
)

// ViteFiles checks Vite dev servers exposed to the network for two ways
// past the server.fs restrictions, without reading a file:
//
//   - CVE-2026-39363 (GHSA-p9ff-h696-f583): the HMR WebSocket's
//     vite:invoke event runs fetchModule with no server.fs check, and a
//     connection without an Origin header needs no token. The check asks
//     it for a file that doesn't exist, outside the project
//     (file:///yw<random>?raw): a vulnerable server tries to read it
//     (ENOENT, naming the path); a fixed one refuses ("fetchModule is
//     disabled in this environment").
//   - CVE-2026-39364 (GHSA-v2wj-q39q-566r): files server.fs.deny names
//     (.env, .env.*) are served with a query (?raw, ?import&raw). The check
//     sends HEAD requests, which carry no body: the plain file must be
//     refused (403: it exists, and is denied; a missing one falls through
//     to the app's page), and both queries answered with a module (200,
//     JavaScript). Nothing of the file leaves the server.
//
// Measured against Vite 7.3.1 (both), 6.4.1 (the WebSocket), and 7.3.2 and
// 6.4.2 (fixed).
type ViteFiles struct{}

func (ViteFiles) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.vite-files",
		Name: "Vite dev server file restrictions bypassed (CVE-2026-39363, CVE-2026-39364)",
		Description: "On Vite dev servers, asks the HMR WebSocket's fetchModule for a file outside the project that " +
			"doesn't exist, and sends HEAD requests for denied .env files with ?raw: whether the server.fs " +
			"restrictions are skipped, without reading a file.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "node", "files"},
		Rules:         []string{ruleViteWSRead, ruleViteDenyRead},
	}
}

func (ViteFiles) Run(ctx context.Context, env *engine.Env) error {
	for _, base := range viteBases(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !isViteClient(ctx, env, base) {
			continue
		}
		if f := probeViteWS(ctx, env, base); f != nil {
			env.Emit(*f)
		}
		if f := probeViteDeny(ctx, env, base); f != nil {
			env.Emit(*f)
		}
		return nil
	}
	return nil
}

// probeViteWS asks the HMR WebSocket's fetchModule for a file outside the
// project that doesn't exist.
func probeViteWS(ctx context.Context, env *engine.Env, base string) *finding.Finding {
	u, err := url.Parse(base)
	if err != nil {
		return nil
	}
	ws, hs, err := env.HTTP.WebSocket(ctx, u, httpx.WSOptions{Protocols: []string{"vite-hmr"}})
	if err != nil {
		return nil
	}
	defer ws.Close()
	missing := "/yw" + strings.ToLower(inject.Letters(12))
	id := "send:yw" + strings.ToLower(inject.Letters(6))
	msg := `{"type":"custom","event":"vite:invoke","data":{"name":"fetchModule","id":"` + id + `","data":["file://` + missing + `?raw",null,{}]}}`
	if ws.Send(msg) != nil {
		return nil
	}
	reply := "response:" + strings.TrimPrefix(id, "send:")
	var answer string
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) && answer == "" && !ws.Closed() {
		for _, m := range ws.Receive(ctx, time.Second, 8) {
			if !m.Sent && strings.Contains(string(m.Data), reply) {
				answer = string(m.Data)
			}
		}
	}
	// ENOENT for the very path asked: fetchModule tried to read it.
	if !strings.Contains(answer, "ENOENT") || !strings.Contains(answer, missing) {
		return nil
	}
	_ = hs
	wex := ws.Evidence() // the handshake, with the messages as its body
	ev := wex.Evidence()
	ev.Payload = msg
	ev.Highlight = "ENOENT"
	ev.Data = map[string]string{
		"asked": "file://" + missing + "?raw (doesn't exist, outside the project)",
		"shown": "fetchModule tried to read the path (ENOENT): the WebSocket reads files with no server.fs check, " +
			"and without a token for a client that sends no Origin (fixed versions refuse: fetchModule is disabled)",
	}
	return &finding.Finding{RuleID: ruleViteWSRead, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: base, Method: http.MethodGet}, Evidence: ev}
}

// viteDenied are files server.fs.deny names by default that a project's
// root often holds.
var viteDenied = []string{".env", ".env.local", ".env.development", ".env.development.local", ".env.production"}

// probeViteDeny sends HEAD requests for denied files, plain and with
// queries: no body, so nothing of a file is read.
func probeViteDeny(ctx context.Context, env *engine.Env, base string) *finding.Finding {
	head := func(u string) *httpx.Exchange {
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, u, nil)
		if err != nil {
			return nil
		}
		ex, err := env.HTTP.Do(req)
		if err != nil {
			return nil
		}
		return ex
	}
	module := func(ex *httpx.Exchange) bool {
		return ex != nil && ex.Response.StatusCode == http.StatusOK &&
			strings.Contains(strings.ToLower(ex.Response.Header.Get("Content-Type")), "javascript")
	}
	for _, name := range viteDenied {
		plain := head(base + name)
		if plain == nil || plain.Response.StatusCode != http.StatusForbidden {
			continue // missing (the app's page), or not denied
		}
		raw := head(base + name + "?raw")
		if !module(raw) {
			return nil
		}
		if !module(head(base + name + "?import&raw")) {
			return nil
		}
		ev := raw.Evidence()
		ev.Payload = name + "?raw"
		ev.Highlight = "200"
		ev.Related = []finding.Exchange{plain.Exchange("The file without a query: refused")}
		ev.Data = map[string]string{
			"file": name,
			"shown": "the file server.fs.deny names is refused (403), but served as a module with ?raw and ?import&raw " +
				"(200): asked with HEAD, so its contents weren't sent",
		}
		return &finding.Finding{RuleID: ruleViteDenyRead, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: base + name + "?raw", Method: http.MethodHead}, Evidence: ev}
	}
	return nil
}
