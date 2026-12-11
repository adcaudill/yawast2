package apps

import (
	"context"
	"net/http"
	"regexp"
	"strings"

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
// base: <script type="module" src="/base/@vite/client">.
var viteClient = regexp.MustCompile(`src=["']([^"']*/)@vite/client["']`)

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
		for _, m := range viteClient.FindAllSubmatch(ex.Body, 4) {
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
