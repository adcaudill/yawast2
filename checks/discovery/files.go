package discovery

import (
	"bytes"
	"context"
	_ "embed"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

//go:embed files.yaml
var filesYAML []byte

type probe struct {
	Path    string `yaml:"path"`
	Rule    string `yaml:"rule"`
	Match   string `yaml:"match"`
	NotHTML bool   `yaml:"not_html"`
	re      *regexp.Regexp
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
	rules := map[string]bool{}
	var ids []string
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
	}
}

func (Files) Run(ctx context.Context, env *engine.Env) error {
	root := *env.Target
	root.Path, root.RawQuery, root.Fragment = "/", "", ""

	// Soft-404 samples: a random file, a random dotfile, a random directory.
	var soft [][]byte
	for _, p := range []string{"/" + inject.Token(12) + ".php", "/." + inject.Token(12), "/" + inject.Token(12) + "/config"} {
		ex, err := env.HTTP.Get(ctx, root.ResolveReference(&url.URL{Path: p}).String())
		if err == nil && ex.Response.StatusCode == 200 {
			soft = append(soft, ex.Body)
		}
	}

	reported := map[string]bool{}
	var found []*httpx.Exchange
	for _, p := range probes {
		if err := ctx.Err(); err != nil {
			return err
		}
		if reported[p.Rule] {
			continue
		}
		ex, err := env.HTTP.Get(ctx, root.ResolveReference(&url.URL{Path: p.Path}).String())
		if err != nil || ex.Response.StatusCode != 200 {
			continue
		}
		if p.NotHTML && strings.Contains(strings.ToLower(ex.Response.Header.Get("Content-Type")), "html") {
			continue
		}
		m := p.re.Find(ex.Body)
		if m == nil || matchesSoft404(p, soft) {
			continue
		}
		reported[p.Rule] = true
		found = append(found, ex)
		ev := ex.Evidence()
		ev.Highlight = string(m)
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

func matchesSoft404(p probe, soft [][]byte) bool {
	for _, b := range soft {
		if p.re.Match(b) {
			return true
		}
	}
	return false
}
