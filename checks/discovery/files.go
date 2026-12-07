package discovery

import (
	"bytes"
	"context"
	_ "embed"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/phpinfo"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

//go:embed files.yaml
var filesYAML []byte

type probe struct {
	Path    string            `yaml:"path"`
	Rule    string            `yaml:"rule"`
	Match   string            `yaml:"match"`
	Status  []int             `yaml:"status"`
	Extract map[string]string `yaml:"extract"`
	NotHTML bool              `yaml:"not_html"`
	// Tech is what the path needs ("php", "java", "server:apache"; see
	// stack.ParseRequirement): skipped when the identified stack rules it out.
	Tech    string `yaml:"tech"`
	Each    bool   `yaml:"each"`
	re      *regexp.Regexp
	extract map[string]*regexp.Regexp
}

func loadProbes() ([]probe, error) {
	var doc struct {
		Probes []probe `yaml:"probes"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(filesYAML))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("files.yaml: %w", err)
	}
	for i := range doc.Probes {
		re, err := regexp.Compile(doc.Probes[i].Match)
		if err != nil {
			return nil, fmt.Errorf("files.yaml %s: %w", doc.Probes[i].Path, err)
		}
		doc.Probes[i].re = re
		if len(doc.Probes[i].Status) == 0 {
			doc.Probes[i].Status = []int{200}
		}
		for name, x := range doc.Probes[i].Extract {
			xre, err := regexp.Compile(x)
			if err != nil {
				return nil, fmt.Errorf("files.yaml %s: extract %s: %w", doc.Probes[i].Path, name, err)
			}
			if xre.NumSubexp() != 1 {
				return nil, fmt.Errorf("files.yaml %s: extract %s needs one capture group", doc.Probes[i].Path, name)
			}
			if doc.Probes[i].extract == nil {
				doc.Probes[i].extract = map[string]*regexp.Regexp{}
			}
			doc.Probes[i].extract[name] = xre
		}
	}
	return doc.Probes, nil
}

var probes = func() []probe {
	p, err := loadProbes()
	if err != nil {
		panic(err)
	}
	return p
}()

func init() { engine.Register(Files{}) }

// Files requests known sensitive paths (phpinfo pages, VCS metadata,
// environment files, server status pages) and confirms each by content.
//
// Before probing, it requests random paths of the same shapes to learn the
// site's "not found" response; probes whose content matches that soft-404
// response are discarded.
type Files struct{}

func (Files) Meta() engine.Meta {
	rules := map[string]bool{ruleErrorVersion: true}
	ids := []string{ruleErrorVersion}
	for _, p := range probes {
		if !rules[p.Rule] {
			rules[p.Rule] = true
			ids = append(ids, p.Rule)
		}
	}
	return engine.Meta{
		ID:   "discovery.files",
		Name: "Sensitive files",
		Description: "Requests well-known sensitive paths (phpinfo, .git, .env, server-status, ...) and " +
			"confirms each by its content, accounting for soft-404 responses.",
		Phase:         engine.PhaseDiscovery,
		Intrusiveness: engine.Safe,
		Tags:          []string{"discovery", "files"},
		Rules:         ids,
		Observes:      []string{"http.not-found"},
	}
}

func (Files) Run(ctx context.Context, env *engine.Env) error {
	// The root, and the target's directory when it names an application
	// (https://host/app/): /app/.git/config is the application's own.
	dirs := []string{"/"}
	if d := facts.TargetDir(env); d != "/" {
		dirs = append(dirs, d)
	}
	versionReported := false
	profile := stack.Of(env)
	skipped := stack.Filtered{Skipped: map[string]int{}}
	for _, dir := range dirs {
		if err := probeFiles(ctx, env, dir, profile, &skipped, &versionReported); err != nil {
			return err
		}
	}
	if n := skipped.Note("known paths"); n != "" {
		env.Note(n)
	}
	return nil
}

// probeFiles requests the known paths under dir.
func probeFiles(ctx context.Context, env *engine.Env, dir string, profile *stack.Profile, skipped *stack.Filtered, versionReported *bool) error {
	root := *env.Target
	root.Path, root.RawQuery, root.Fragment = dir, "", ""
	at := func(p string) string { // a probe path under dir
		return strings.TrimSuffix(dir, "/") + p
	}

	// Soft-404 samples: a random file, a random dotfile, a random directory.
	// Error pages are also checked for server version banners.
	var soft [][]byte
	statuses := map[string]string{}
	for i, p := range []string{"/" + inject.Token(12) + ".php", "/." + inject.Token(12), "/" + inject.Token(12) + "/config"} {
		ex, err := env.HTTP.Get(ctx, root.ResolveReference(&url.URL{Path: at(p)}).String())
		if err != nil {
			continue
		}
		statuses[[]string{"file", "dotfile", "directory"}[i]] = strconv.Itoa(ex.Response.StatusCode)
		if ex.Response.StatusCode == 200 {
			soft = append(soft, ex.Body)
		} else {
			engine.Append(env.KB, facts.ErrorPages, ex)
			if !*versionReported {
				*versionReported = errorPageVersion(env, &root, ex)
			}
		}
	}

	if dir == "/" && len(statuses) > 0 {
		// yawast-ng reported servers that don't answer 404 for missing
		// files and paths; it's context for discovery, not a flaw.
		value := "404"
		for _, st := range statuses {
			if st != "404" {
				value = "other errors"
			}
		}
		if len(soft) > 0 {
			value = "soft 404"
		}
		env.Observe(finding.Observation{Kind: "http.not-found", Subject: root.String(), Value: value, Data: statuses})
	}
	reported := map[string]bool{}
	var found []*httpx.Exchange
	for _, p := range probes {
		if err := ctx.Err(); err != nil {
			return err
		}
		if reported[p.Rule] && !p.Each {
			continue
		}
		if p.Tech != "" {
			if ex, why := profile.ExcludesReq(stack.ParseRequirement(p.Tech)); ex {
				if dir != "/" {
					continue // counted at the root
				}
				skipped.Skipped[p.Tech]++
				skipped.Total++
				if skipped.Reason == "" {
					skipped.Reason = why
				}
				continue
			}
		}
		// RawPath keeps sub-delimiters such as "!" literal, as written in
		// files.yaml ("/secure/Signup!default.jspa"), where Go would escape them.
		ex, err := env.HTTP.Get(ctx, root.ResolveReference(&url.URL{Path: at(p.Path), RawPath: at(p.Path)}).String())
		if err != nil || !slices.Contains(p.Status, ex.Response.StatusCode) {
			continue
		}
		if p.NotHTML && strings.Contains(strings.ToLower(ex.Response.Header.Get("Content-Type")), "html") {
			continue
		}
		// Match only content the server produced, not the requested path
		// echoed back (a not-found page saying "/struts2-showcase/ not found").
		m := p.re.Find(withoutPath(ex.Body, at(p.Path)))
		if m == nil || matchesSoft404(p, soft) {
			continue
		}
		reported[p.Rule] = true
		found = append(found, ex)
		ev := ex.Evidence()
		ev.Highlight = string(m)
		for name, xre := range p.extract {
			if xm := xre.FindSubmatch(ex.Body); xm != nil {
				if ev.Data == nil {
					ev.Data = map[string]string{}
				}
				ev.Data[name] = string(xm[1])
			}
		}
		if p.Rule == rulePHPInfo && phpinfo.Is(ex.Body) {
			if ev.Data == nil {
				ev.Data = map[string]string{}
			}
			for k, v := range phpinfo.Details(ex.Body) {
				ev.Data[k] = v
			}
		}
		env.Emit(finding.Finding{
			RuleID:     p.Rule,
			Confidence: finding.ConfidenceCertain,
			Location:   finding.Location{URL: ex.Request.URL.String(), Method: "GET"},
			Evidence:   ev,
		})
	}
	// Make discovered files available to analysis checks (e.g. headers).
	engine.Append(env.KB, facts.Pages, found...)
	return nil
}

// withoutPath removes the request path, in the forms pages echo it, from body.
func withoutPath(body []byte, path string) []byte {
	for _, v := range []string{path, url.PathEscape(path), html.EscapeString(path)} {
		body = bytes.ReplaceAll(body, []byte(v), nil)
	}
	return body
}

func matchesSoft404(p probe, soft [][]byte) bool {
	for _, b := range soft {
		if p.re.Match(b) {
			return true
		}
	}
	return false
}

const ruleErrorVersion = "http.errors.version-disclosure"

// serverBanners match version signatures on default error pages.
var serverBanners = regexp.MustCompile(`nginx/\d+\.\d+(?:\.\d+)?(?: \([^)]*\))?|Apache/\d+\.\d+(?:\.\d+)?(?: \([^)]*\))? Server at|Apache Tomcat/\d+\.\d+(?:\.\d+)?|Microsoft-IIS/\d+\.\d+|Jetty\(\d+[^)]*\)|lighttpd/\d+\.\d+(?:\.\d+)?|openresty/\d+(?:\.\d+)+|Werkzeug/\d+\.\d+(?:\.\d+)?`)

// errorPageVersion reports a server version shown on an error page. The
// location is the site root (the probed path is random), so the finding's
// fingerprint is stable across runs.
func errorPageVersion(env *engine.Env, root *url.URL, ex *httpx.Exchange) bool {
	return reportBanner(env, root, ex, serverBanners, "error-page", nil)
}

// reportBanner reports a version banner matched by re on an error response.
// Each banner is one finding (its Key), however many probes show it, and
// different banners (a proxy's and the application server's) are reported
// apart. how says which probe found it.
func reportBanner(env *engine.Env, root *url.URL, ex *httpx.Exchange, re *regexp.Regexp, how string, data map[string]string) bool {
	if ex.Response.StatusCode < 400 {
		return false
	}
	m := re.Find(ex.Body)
	if m == nil {
		return false
	}
	ev := ex.Evidence()
	ev.Highlight = string(m)
	ev.Data = map[string]string{"status": strconv.Itoa(ex.Response.StatusCode), "found_by": how}
	for k, v := range data {
		ev.Data[k] = v
	}
	env.Emit(finding.Finding{
		RuleID:     ruleErrorVersion,
		Confidence: finding.ConfidenceCertain,
		Location:   finding.Location{URL: root.String(), Method: "GET"},
		Key:        string(m),
		Evidence:   ev,
	})
	return true
}
