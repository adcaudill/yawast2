package stack

import (
	"fmt"
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/errmsg"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/software"
)

// knownNames map names users give to --assume to dimensions.
var knownNames = map[string][2]string{
	"windows": {OS, "windows"}, "linux": {OS, "unix"}, "unix": {OS, "unix"}, "bsd": {OS, "unix"},
	"apache": {Server, "apache"}, "nginx": {Server, "nginx"}, "iis": {Server, "iis"}, "tomcat": {Server, "tomcat"},
	"php": {Language, "php"}, "aspnet": {Language, "aspnet"}, "asp.net": {Language, "aspnet"}, "asp": {Language, "asp"},
	"java": {Language, "java"}, "python": {Language, "python"}, "ruby": {Language, "ruby"}, "node": {Language, "node"},
	"nodejs": {Language, "node"}, "perl": {Language, "perl"}, "cfml": {Language, "cfml"}, "coldfusion": {Language, "cfml"},
	"mysql": {Database, "mysql"}, "mariadb": {Database, "mysql"}, "mssql": {Database, "mssql"},
	"postgresql": {Database, "postgresql"}, "postgres": {Database, "postgresql"}, "oracle": {Database, "oracle"},
	"sqlite": {Database, "sqlite"}, "wordpress": {Framework, "wordpress"}, "drupal": {Framework, "drupal"},
	"rails": {Framework, "rails"}, "django": {Framework, "django"}, "laravel": {Framework, "laravel"},
	"go": {Language, "go"}, "golang": {Language, "go"}, "gitea": {Framework, "gitea"},
}

// ParseAssumption reads a --assume value: a known name ("php", "linux"),
// or "dimension:name".
func ParseAssumption(s string) (dim, name string, err error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if d, n, ok := strings.Cut(s, ":"); ok {
		switch d {
		case OS, Server, Language, Framework, Database:
			return d, n, nil
		}
		return "", "", fmt.Errorf("unknown stack dimension %q in %q", d, s)
	}
	if t, ok := knownNames[s]; ok {
		return t[0], t[1], nil
	}
	return "", "", fmt.Errorf("unknown technology %q (use dimension:name, such as language:php)", s)
}

var errRules = sync.OnceValue(errmsg.Default)

// FromExchanges builds a profile from responses, applying the scan's
// settings (--stack off, --assume).
func FromExchanges(settings engine.Settings, exs ...*httpx.Exchange) *Profile {
	return fromExchanges(settings, "", exs...)
}

// fromExchanges is FromExchanges, taking versions only from responses of
// host (any, when ""): another host's server says nothing of the target's.
func fromExchanges(settings engine.Settings, host string, exs ...*httpx.Exchange) *Profile {
	p := New()
	for _, ex := range exs {
		p.FromExchange(ex)
		if ex != nil && ex.Response != nil && ex.Response.StatusCode >= 400 {
			p.FromErrors(ex, errRules())
		}
		if ex != nil && ex.Response != nil && ex.Request != nil && (host == "" || strings.EqualFold(ex.Request.URL.Host, host)) {
			for _, d := range software.Identify(ex) {
				p.addDetection(d, ex.Request.URL.String())
			}
			if strings.Contains(strings.ToLower(ex.Response.Header.Get("Content-Type")), "html") {
				p.addInstalls(ex.Request.URL.Host, ex.Body)
			}
		}
	}
	for _, a := range settings.Assume {
		if dim, name, err := ParseAssumption(a); err == nil {
			p.Add(dim, name, Certain, Evidence{Signal: "--assume " + a})
		}
	}
	p.finish()
	p.Disabled = settings.Stack == "off"
	return p
}

// cache holds the last profile built for a knowledge base, with the input
// sizes it was built from.
type cacheEntry struct {
	pages, errors, links int
	proxy                bool // recon.proxy's result was in
	p                    *Profile
}

var cacheKey = engine.NewKey[*cacheEntry]("stack.profile")

// Of returns the profile from everything collected so far: the target page,
// crawled and discovered pages, error pages, and the server errors probes
// triggered. It is rebuilt when more has been collected.
func Of(env *engine.Env) *Profile {
	pages := facts.SortedPages(env.KB)
	errs := engine.Slice(env.KB, facts.ErrorPages)
	var serverErrs []*httpx.Exchange
	if env.HTTP != nil {
		serverErrs = env.HTTP.ServerErrors()
	}
	info, proxyKnown := engine.Get(env.KB, facts.Proxy)
	links := engine.Slice(env.KB, facts.LinkedPaths)
	if c, ok := engine.Get(env.KB, cacheKey); ok && c.pages == len(pages) && c.errors == len(errs)+len(serverErrs) && c.links == len(links) && c.proxy == proxyKnown {
		return c.p
	}
	all := append(append(append([]*httpx.Exchange{}, pages...), errs...), serverErrs...)
	p := fromExchanges(env.Settings, env.Target.Host, all...)
	p.fromLinks(env.Target, links)
	if proxyKnown {
		p.SetTiers(info.Proxied, info.FrontDim, info.Front, info.OriginDim, info.Origin)
	}
	engine.Set(env.KB, cacheKey, &cacheEntry{pages: len(pages), errors: len(errs) + len(serverErrs), links: len(links), proxy: proxyKnown, p: p})
	return p
}

// Filtered is the result of filtering probes by the profile.
type Filtered struct {
	Skipped map[string]int // by extension or item label
	Total   int
	Reason  string // why, from the first exclusion
}

// Note describes what was skipped, for a check's report note; "" if
// nothing was.
func (f Filtered) Note(what string) string {
	if f.Total == 0 {
		return ""
	}
	var parts []string
	for _, k := range sortedKeys(f.Skipped) {
		parts = append(parts, fmt.Sprintf("%s: %d", k, f.Skipped[k]))
	}
	return fmt.Sprintf("skipped %d %s that cannot apply to this stack (%s): %s; --stack off tests them all",
		f.Total, what, strings.Join(parts, ", "), f.Reason)
}

func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// FilterPaths drops paths whose extension only languages the profile
// excludes serve (for example .php on an identified ASP.NET site). Paths
// with neutral extensions (.html, .txt, none) are kept.
func (p *Profile) FilterPaths(paths []string) ([]string, Filtered) {
	f := Filtered{Skipped: map[string]int{}}
	kept := make([]string, 0, len(paths))
	excluded := map[string]bool{} // by extension
	for _, w := range paths {
		ext := strings.ToLower(path.Ext(w))
		langs := extensionLanguages[ext]
		if len(langs) == 0 {
			kept = append(kept, w)
			continue
		}
		ex, seen := excluded[ext]
		if !seen {
			var why string
			ex, why = p.Excludes(Language, langs...)
			excluded[ext] = ex
			if ex && f.Reason == "" {
				f.Reason = why
			}
		}
		if ex {
			f.Skipped[ext]++
			f.Total++
			continue
		}
		kept = append(kept, w)
	}
	return kept, f
}

func init() {
	engine.SetApplicability(func(env *engine.Env, r engine.Requirement) (bool, string) {
		return Of(env).ExcludesReq(r)
	})
}

// Needs builds a check's requirement: any of names in dim, unless the
// stack rules them out.
func Needs(dim string, names ...string) engine.Requirement {
	return engine.Requirement{Dimension: dim, Names: names}
}

// Shows builds a check's requirement for evidence: any of names in dim,
// shown by something the scan collected.
func Shows(dim string, names ...string) engine.Requirement {
	return engine.Requirement{Dimension: dim, Names: names, Evidence: true}
}
