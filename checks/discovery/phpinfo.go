package discovery

import (
	"context"
	"net/url"
	"path"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/phpinfo"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(PHPInfo{}) }

const rulePHPInfo = "http.files.phpinfo"

// maxPHPInfoFetches bounds the linked paths fetched, and maxPHPInfoDirs
// the crawled directories where common phpinfo names are tried.
const (
	maxPHPInfoFetches = 20
	maxPHPInfoDirs    = 10
)

// phpinfoNames are the names yawast-ng tried in every directory.
var phpinfoNames = []string{"phpinfo.php", "info.php"}

// PHPInfo finds phpinfo() pages the site itself leads to, whatever they are
// called: every page the crawl collected is checked for phpinfo() output,
// and linked paths named like phpinfo pages that the crawl did not fetch
// (its page or depth budget) are requested. discovery.files covers the
// well-known paths at the root; common names (phpinfo.php, info.php) are
// also tried in the crawled directories, as yawast-ng did, unless the
// stack rules PHP out. Findings list what the page discloses (version, system,
// paths, security settings, and the names of secret-looking environment
// variables).
type PHPInfo struct{}

func (PHPInfo) Meta() engine.Meta {
	return engine.Meta{
		ID:   "discovery.phpinfo",
		Name: "phpinfo() pages (crawled)",
		Description: "Recognizes phpinfo() output on crawled pages, requests linked paths named like phpinfo " +
			"pages, and tries phpinfo.php and info.php in crawled directories.",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Passive,
		Escalates:     []engine.Escalation{{Level: engine.Safe, Adds: "Requests phpinfo() pages by their common names, in the root and the crawled directories (not where the stack rules PHP out)."}},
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
	if !env.Allows(engine.Safe) {
		return nil
	}
	if ex, why := stack.Of(env).Excludes(stack.Language, "php"); ex {
		env.Log.Debug("phpinfo names not tried", "why", why)
		return nil
	}
	dirs := map[string]bool{"/": true} // the root is discovery.files'
	tried := 0
	for _, page := range facts.SortedPages(env.KB) {
		dir := path.Dir(page.Request.URL.Path)
		if strings.HasSuffix(page.Request.URL.Path, "/") {
			dir = strings.TrimSuffix(page.Request.URL.Path, "/")
		}
		if dir == "" || dir == "." {
			dir = "/"
		}
		if dirs[dir] || !strings.EqualFold(page.Request.URL.Host, env.Target.Host) {
			continue
		}
		dirs[dir] = true
		if tried == maxPHPInfoDirs {
			break
		}
		tried++
		for _, name := range phpinfoNames {
			if err := ctx.Err(); err != nil {
				return err
			}
			p := path.Join(dir, name)
			if fetched[p] {
				continue
			}
			fetched[p] = true
			ex, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: p}).String())
			if err == nil && ex.Response.StatusCode == 200 && phpinfo.Is(ex.Body) {
				emitPHPInfo(env, ex, "common name")
			}
		}
	}
	return nil
}

func emitPHPInfo(env *engine.Env, ex *httpx.Exchange, how string) {
	if how != "crawled page" {
		engine.Append(env.KB, facts.Pages, ex) // for software.versions: the PHP version it shows
	}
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
