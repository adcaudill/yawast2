package web

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(AliasTraversal{}) }

const ruleAliasTraversal = "http.alias-traversal"

// maxAliasPrefixes bounds the directory prefixes tried.
const maxAliasPrefixes = 20

// staticFile is a file an alias usually serves: prefixes holding one are
// tried first.
var staticFile = regexp.MustCompile(`(?i)\.(?:css|js|mjs|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|otf|txt|pdf|zip|mp4|webm|mp3|json|xml)$`)

// AliasTraversal finds nginx's "off-by-slash": a location without a
// trailing slash whose alias has one (location /static { alias
// /app/static/; }), where /static../ is /app/static/../, the directory above
// the alias, often the application's source and configuration. For each
// directory prefix of the site's files (pages, the scripts, stylesheets, and
// images they load, and the static files they link to; prefixes holding
// static files first, up to 20), it requests a known file with "." after
// the prefix (/static./css/app.css): only a location matched without its
// slash, onto an alias with one, serves the file there. Then the parent:
// "../" and the alias directory's name back (/static../static/css/app.css),
// trying the location's name and the usual ones (assets, public, ...):
// certain when the file comes back that way, firm when the name isn't
// guessed. A control through a random directory must not serve the file,
// so a server that answers every path the same (a single-page app's
// fallback) isn't reported, nor may the prefix with letters after it (an
// application route that ignores part of its segment, such as a slug).
// Only files the site already serves are
// requested. Validated on nginx (the off-by-slash, with the directory named
// like the location, renamed, and unguessable; the fixed and slashless
// aliases; root; and a single-page app's fallback) in test/labs/nginx-alias.
type AliasTraversal struct{}

func (AliasTraversal) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.alias-traversal",
		Name: "Alias traversal (nginx off-by-slash)",
		Description: "Requests the site's own files through each directory prefix with \".\" and \"../\" " +
			"(/static./app.css, /static../static/app.css) and reports prefixes that serve them, which reach the " +
			"directory above an alias.",
		Phase:         engine.PhaseActive,
		Requires:      []engine.Requirement{stack.Shows(stack.Server, "nginx")},
		Intrusiveness: engine.Safe,
		Tags:          []string{"traversal", "deployment"},
		Rules:         []string{ruleAliasTraversal},
	}
}

// aliasCandidates maps each directory prefix (without its trailing slash)
// of the site's files to one file under it, shallowest prefixes first.
func aliasCandidates(env *engine.Env) []([2]string) {
	files := map[string]bool{}
	for _, ex := range pages(env) {
		if !sameHost(env.Target, ex.Request.URL) {
			continue
		}
		if ex.Response.StatusCode == http.StatusOK {
			files[ex.Request.URL.Path] = true
		}
		if isHTML(ex) {
			for _, r := range htmlx.Resources(ex.Request.URL, ex.Body) {
				if sameHost(env.Target, r.URL) {
					files[r.URL.Path] = true
				}
			}
			// Linked files too: the crawl doesn't fetch them all (a
			// download, a text file), and this check fetches each itself.
			links, _ := htmlx.Parse(ex.Request.URL, ex.Body)
			for _, l := range links {
				if sameHost(env.Target, l) && staticFile.MatchString(l.Path) {
					files[l.Path] = true
				}
			}
		}
	}
	// Files rendered pages loaded that their HTML doesn't name (a frame a
	// script added: Streamlit's components).
	for _, l := range engine.Slice(env.KB, facts.LoadedFiles) {
		if u, err := url.Parse(l); err == nil && sameHost(env.Target, u) {
			files[u.Path] = true
		}
	}
	var names []string
	for f := range files {
		names = append(names, f)
	}
	sort.Strings(names)
	// Static files first, so their prefixes are paired with one of them.
	sort.SliceStable(names, func(i, j int) bool { return staticFile.MatchString(names[i]) && !staticFile.MatchString(names[j]) })
	byPrefix := map[string]string{}
	for _, f := range names {
		if strings.HasSuffix(f, "/") || strings.Contains(f, "..") {
			continue
		}
		for d := path.Dir(f); d != "/" && d != "."; d = path.Dir(d) {
			if _, ok := byPrefix[d]; !ok {
				byPrefix[d] = f
			}
		}
	}
	var out [][2]string
	for p, f := range byPrefix {
		out = append(out, [2]string{p, f})
	}
	sort.Slice(out, func(i, j int) bool {
		if a, b := staticFile.MatchString(out[i][1]), staticFile.MatchString(out[j][1]); a != b {
			return a
		}
		if a, b := strings.Count(out[i][0], "/"), strings.Count(out[j][0], "/"); a != b {
			return a < b
		}
		return out[i][0] < out[j][0]
	})
	if len(out) > maxAliasPrefixes {
		out = out[:maxAliasPrefixes]
	}
	return out
}

// aliasDirNames are names an alias's directory often has, for climbing
// back into it from its parent when it isn't named like the location.
var aliasDirNames = []string{"static", "assets", "public", "media", "files", "dist", "build"}

func (AliasTraversal) Run(ctx context.Context, env *engine.Env) error {
	origin := &url.URL{Scheme: env.Target.Scheme, Host: env.Target.Host}
	get := func(p string) *httpx.Exchange {
		ex, err := env.HTTP.Get(ctx, origin.ResolveReference(&url.URL{Path: p}).String())
		if err != nil {
			return nil
		}
		return ex
	}
	same := func(ex *httpx.Exchange, body []byte) bool {
		return ex != nil && ex.Response.StatusCode == http.StatusOK && bytes.Equal(ex.Body, body)
	}
	for _, c := range aliasCandidates(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		prefix, file := c[0], c[1]
		orig := get(file)
		if orig == nil || orig.Response.StatusCode != http.StatusOK || len(orig.Body) == 0 {
			continue
		}
		rest := strings.TrimPrefix(file, prefix)
		// /static./css/app.css: only a location matched by prefix without its
		// slash, onto an alias ending in one, serves the file there.
		dot := prefix + "." + rest
		dex := get(dot)
		if !same(dex, orig.Body) {
			continue
		}
		control := prefix + "../yw" + strings.ToLower(inject.Letters(10)) + rest
		if same(get(control), orig.Body) {
			continue // every path answers the same
		}
		// The prefix with letters after it: an alias's location still
		// matches it, but maps it to a file that isn't there. An application
		// route that ignores part of its segment (Flarum's /d/2-<slug>, any
		// slug) serves the same page, and so the dot too.
		if same(get(prefix+"yw"+strings.ToLower(inject.Letters(8))+rest), orig.Body) {
			continue
		}
		// The parent: back into the alias's directory by its name, if one
		// of the usual names (or the location's) is it.
		ev, conf, probe := dex.Evidence(), finding.ConfidenceFirm, dot
		data := map[string]string{"prefix": prefix, "file": file,
			"shown":   prefix + "." + rest + " serves " + file + ": " + prefix + " is matched without its slash, onto an alias that has one",
			"control": "the same file through a random directory (" + control + ") wasn't served"}
		names := append([]string{path.Base(prefix)}, aliasDirNames...)
		for _, name := range slices.Compact(names) {
			up := prefix + "../" + name + rest
			if uex := get(up); same(uex, orig.Body) {
				ev, conf, probe = uex.Evidence(), finding.ConfidenceCertain, up
				data["reaches"] = "the alias's parent directory (" + up + " climbs out and back into " + name + "/)"
				break
			}
		}
		if conf == finding.ConfidenceFirm {
			data["reaches"] = "the alias's parent directory, by the same mapping (" + prefix + "../); the alias's own directory name wasn't guessed, so it wasn't read back"
		}
		ev.Payload = probe
		ev.Data = data
		env.Emit(finding.Finding{RuleID: ruleAliasTraversal, Confidence: conf,
			Location: finding.Location{URL: origin.ResolveReference(&url.URL{Path: prefix + "../"}).String(), Method: http.MethodGet},
			Evidence: ev})
	}
	return nil
}
