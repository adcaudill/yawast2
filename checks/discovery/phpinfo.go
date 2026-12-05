package discovery

import (
	"context"
	"net/url"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/phpinfo"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(PHPInfo{}) }

const rulePHPInfo = "http.files.phpinfo"

// maxPHPInfoFetches bounds the linked paths fetched.
const maxPHPInfoFetches = 20

// PHPInfo finds phpinfo() pages the site itself leads to, whatever they are
// called: every page the crawl collected is checked for phpinfo() output,
// and linked paths named like phpinfo pages that the crawl did not fetch
// (its page or depth budget) are requested. discovery.files covers the
// well-known paths. Findings list what the page discloses (version, system,
// paths, security settings, and the names of secret-looking environment
// variables).
type PHPInfo struct{}

func (PHPInfo) Meta() engine.Meta {
	return engine.Meta{
		ID:   "discovery.phpinfo",
		Name: "phpinfo() pages (crawled)",
		Description: "Recognizes phpinfo() output on crawled pages, and requests linked paths named like phpinfo " +
			"pages, whatever their name or location.",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Passive,
		Tags:          []string{"discovery", "php"},
		Rules:         []string{rulePHPInfo},
	}
}

func (PHPInfo) Run(ctx context.Context, env *engine.Env) error {
	fetched := map[string]bool{}
	for _, ex := range facts.SortedPages(env.KB) {
		fetched[ex.Request.URL.Path] = true
		if ex.Response.StatusCode == 200 && phpinfo.Is(ex.Body) {
			emitPHPInfo(env, ex, "crawled page")
		}
	}
	fetches := 0
	for _, p := range engine.Slice(env.KB, facts.LinkedPaths) {
		if fetched[p] || !phpinfo.LikelyPath(p) {
			continue
		}
		if fetches >= maxPHPInfoFetches {
			break
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		fetched[p] = true
		fetches++
		ex, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: p}).String())
		if err == nil && ex.Response.StatusCode == 200 && phpinfo.Is(ex.Body) {
			emitPHPInfo(env, ex, "linked")
		}
	}
	return nil
}

func emitPHPInfo(env *engine.Env, ex *httpx.Exchange, how string) {
	ev := ex.Evidence()
	ev.Data = phpinfo.Details(ex.Body)
	ev.Data["found"] = how
	if v := ev.Data["php_version"]; v != "" {
		ev.Highlight = "PHP Version " + v
	}
	env.Emit(finding.Finding{
		RuleID:     rulePHPInfo,
		Confidence: finding.ConfidenceCertain,
		Location:   finding.Location{URL: ex.Request.URL.String(), Method: "GET"},
		Evidence:   ev,
	})
}
