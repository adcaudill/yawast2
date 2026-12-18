// Package endpoints is a catalog of products' parameterized endpoints that
// nothing on a site links to: an XML-RPC handler, an RPC script, an API
// taking a URL. discovery.product-endpoints makes them injection points on
// the products it recognizes, so the generic checks test them as they test
// what the crawl finds. The catalog holds where products take input, not
// their flaws: a CVE stays with the check that finds its kind.
package endpoints

import (
	_ "embed"
	"fmt"
	"regexp"

	"go.yaml.in/yaml/v3"
)

//go:embed endpoints.yaml
var raw []byte

// Product is a product the catalog recognizes, and its endpoints.
type Product struct {
	Name string `yaml:"name"`
	// Pages match a collected page's body; Headers match its response
	// headers (name: pattern). Either recognizes the product.
	Pages   []string          `yaml:"pages"`
	Headers map[string]string `yaml:"headers"`
	// Probe, when the pages don't show the product, is a path to ask and a
	// pattern its answer matches.
	Probe *Probe `yaml:"probe"`

	Endpoints []Endpoint `yaml:"endpoints"`

	pages   []*regexp.Regexp
	headers map[string]*regexp.Regexp
}

// Probe is one request that recognizes a product.
type Probe struct {
	Path  string `yaml:"path"`
	Match string `yaml:"match"`
	re    *regexp.Regexp
}

// Endpoint is a request the product takes input in: a path with a sample
// query, or a body (its content type), and headers the request needs.
type Endpoint struct {
	Method      string            `yaml:"method"`
	Path        string            `yaml:"path"`
	Query       string            `yaml:"query"`
	ContentType string            `yaml:"content_type"`
	Body        string            `yaml:"body"`
	Headers     map[string]string `yaml:"headers"`
}

var catalog []Product

func init() {
	if err := yaml.Unmarshal(raw, &struct {
		Products *[]Product `yaml:"products"`
	}{&catalog}); err != nil {
		panic(fmt.Sprintf("endpoints.yaml: %v", err))
	}
	for i := range catalog {
		p := &catalog[i]
		for _, s := range p.Pages {
			p.pages = append(p.pages, regexp.MustCompile(s))
		}
		p.headers = map[string]*regexp.Regexp{}
		for k, v := range p.Headers {
			p.headers[k] = regexp.MustCompile(v)
		}
		if p.Probe != nil {
			p.Probe.re = regexp.MustCompile(p.Probe.Match)
		}
		for j := range p.Endpoints {
			if p.Endpoints[j].Method == "" {
				p.Endpoints[j].Method = "GET"
			}
		}
	}
}

// All returns the catalog.
func All() []Product { return catalog }

// MatchPage reports whether a page (its body and headers) shows the product.
func (p Product) MatchPage(body []byte, header func(string) string) bool {
	for _, re := range p.pages {
		if re.Match(body) {
			return true
		}
	}
	for k, re := range p.headers {
		if v := header(k); v != "" && re.MatchString(v) {
			return true
		}
	}
	return false
}

// MatchProbe reports whether the probe's answer shows the product.
func (p Product) MatchProbe(body []byte) bool { return p.Probe != nil && p.Probe.re.Match(body) }
