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

func init() { engine.Register(ViteRSC{}) }

const ruleViteRSC = "app.vite.cve-2025-67489"

// ViteRSC checks Vite dev servers running @vitejs/plugin-rsc for
// CVE-2025-67489 (GHSA-j76j-5p5g-9wfr): on the dev server, a server
// function's id from the request goes to import() as is, so a request
// names any module (a data: URL, which the advisory's exploit runs).
//
// The check runs no code of its own. It asks for two server functions no
// app has, by the plugin starter's convention (POST <page>_.rsc, the id in
// x-rsc-action): a module that doesn't exist (/yw<random>.js), and
// node:path's sep, a string in a module Node already has. A vulnerable
// server imports both: the first fails (the usual error), the second loads,
// and calling a string fails later (TypeError: action.apply is not a
// function), so the app renders its answer instead (an RSC payload). A
// fixed server refuses both alike (invalid server reference). Nothing is
// called: sep isn't a function.
//
// Apps that route server functions their own way aren't reached: the
// check knows the starter's convention, which apps built from it keep.
// Measured against plugin-rsc 0.5.5 (vulnerable) and 0.5.6 (fixed).
type ViteRSC struct{}

func (ViteRSC) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.vite-rsc",
		Name: "Vite RSC plugin server function import (CVE-2025-67489)",
		Description: "On Vite dev servers running @vitejs/plugin-rsc, calls two server functions no app has (a missing " +
			"module, and node:path's sep, which isn't a function): whether the id is imported as given. Nothing is run.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "node", "rce"},
		Rules:         []string{ruleViteRSC},
	}
}

// rscEntry matches the plugin's browser entry in a dev server's page, and
// its base: import("/base/@id/__x00__virtual:vite-rsc/entry-browser").
var rscEntry = regexp.MustCompile(`import\(["']([^"']*/)@id/__x00__virtual:vite-rsc/entry-browser["']\)`)

func (ViteRSC) Run(ctx context.Context, env *engine.Env) error {
	seen := map[string]bool{}
	for _, ex := range facts.SortedPages(env.KB) {
		if ex.Request.Method != http.MethodGet || ex.Response.StatusCode != http.StatusOK {
			continue
		}
		m := rscEntry.FindSubmatch(ex.Body)
		if m == nil {
			continue
		}
		base, err := ex.Request.URL.Parse(string(m[1]))
		if err != nil || !strings.EqualFold(base.Host, env.Target.Host) || seen[base.String()] {
			continue
		}
		seen[base.String()] = true
		if !isViteClient(ctx, env, base.String()) {
			continue
		}
		page := *ex.Request.URL
		page.RawQuery, page.Fragment = "", ""
		if f := probeViteRSC(ctx, env, page.String()); f != nil {
			env.Emit(*f)
			return nil
		}
		if len(seen) >= 2 || ctx.Err() != nil {
			break
		}
	}
	return nil
}

// rscCall calls server function id on page, as the plugin starter does.
func rscCall(ctx context.Context, env *engine.Env, page, id string) *httpx.Exchange {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, page+"_.rsc", strings.NewReader("[]"))
	if err != nil {
		return nil
	}
	req.Header.Set("x-rsc-action", id)
	req.Header.Set("Content-Type", "text/plain;charset=UTF-8")
	ex, err := env.HTTP.Do(req)
	if err != nil {
		return nil
	}
	return ex
}

// loaded reports whether an answer shows the server function's module was
// loaded: the app went on to render (an RSC payload), or failed calling it.
func loaded(ex *httpx.Exchange) bool {
	return strings.Contains(strings.ToLower(ex.Response.Header.Get("Content-Type")), "text/x-component") ||
		strings.Contains(string(ex.Body), "is not a function")
}

func probeViteRSC(ctx context.Context, env *engine.Env, page string) *finding.Finding {
	const builtin = "node:path#sep"
	var hit, miss *httpx.Exchange
	var missing string
	for range 2 {
		missing = "/yw" + strings.ToLower(inject.Letters(10)) + ".js#yw" + strings.ToLower(inject.Letters(6))
		miss = rscCall(ctx, env, page, missing)
		hit = rscCall(ctx, env, page, builtin)
		if miss == nil || hit == nil || loaded(miss) || !loaded(hit) {
			return nil
		}
	}
	ev := hit.Evidence()
	ev.Payload = "x-rsc-action: " + builtin
	ev.Highlight = "is not a function"
	if !strings.Contains(string(hit.Body), ev.Highlight) {
		ev.Highlight = ""
	}
	ev.Related = []finding.Exchange{miss.Exchange("A module that doesn't exist (" + missing + "): the import failed")}
	ev.Data = map[string]string{
		"shown": "the server function id was imported as given: node:path loaded (its sep, a string, failed when " +
			"called: nothing ran), and a missing module failed to; fixed versions refuse ids that aren't the app's " +
			"server functions",
	}
	return &finding.Finding{RuleID: ruleViteRSC, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: page + "_.rsc", Method: http.MethodPost}, Evidence: ev}
}
