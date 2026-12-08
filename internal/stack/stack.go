// Package stack builds a profile of the target's technology stack from what
// the scan has already collected (headers, cookies, page markers, URL
// extensions, error messages), and decides when that profile is confident
// enough to rule a technology out, so checks can skip probes that cannot
// apply.
//
// The rule is conservative: nothing is ever excluded for lack of evidence.
// A technology is excluded only when a conflicting alternative is
// identified with certainty, and (for languages, which sites mix) when no
// collected page shows any sign of the excluded one.
package stack

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
)

// Confidence ranks evidence.
type Confidence int

const (
	Tentative Confidence = iota + 1
	Firm
	Certain
)

func (c Confidence) String() string {
	switch c {
	case Certain:
		return "certain"
	case Firm:
		return "firm"
	}
	return "tentative"
}

// Dimensions of a stack.
const (
	OS        = "os"        // windows, unix
	Server    = "server"    // apache, nginx, iis, tomcat, ...
	Language  = "language"  // php, aspnet, asp, java, python, ruby, node, perl, cfml
	Framework = "framework" // wordpress, drupal, rails, django, laravel, ...
	Database  = "database"  // mysql, mssql, postgresql, oracle, sqlite, ...
	Edge      = "edge"      // cloudflare, akamai, ... (a CDN or proxy in front)
)

// Dimensions lists the dimensions in report order.
var Dimensions = []string{Edge, Server, OS, Language, Framework, Database}

// Evidence is one observation supporting a value.
type Evidence struct {
	Signal string // e.g. "X-Powered-By: PHP/8.2.1"
	URL    string
}

// Value is an identified technology.
type Value struct {
	Name       string
	Confidence Confidence
	Evidence   []Evidence
	// beyondHeader is the confidence from evidence other than a Server
	// header, which, behind a proxy, may be the proxy's.
	beyondHeader Confidence
}

// Profile is what the scan knows about the stack.
type Profile struct {
	// proxied is set when the evidence shows a proxy or CDN in front of the
	// origin; front and origin are the tiers' values, when identified.
	proxied       bool
	front, origin string
	values        map[string]map[string]*Value
	versions      map[string]*versionInfo    // by software key (apache_httpd, ...)
	installs      map[string]map[string]bool // install paths of multi-install applications
	Disabled      bool                       // --stack off: nothing is excluded
}

// New returns an empty profile.
func New() *Profile { return &Profile{values: map[string]map[string]*Value{}} }

// Add records evidence for a value, keeping the highest confidence.
func (p *Profile) Add(dim, name string, c Confidence, ev Evidence) {
	name = strings.ToLower(name)
	if p.values[dim] == nil {
		p.values[dim] = map[string]*Value{}
	}
	v := p.values[dim][name]
	if v == nil {
		v = &Value{Name: name}
		p.values[dim][name] = v
	}
	if c > v.Confidence {
		v.Confidence = c
	}
	if c > v.beyondHeader && !strings.HasPrefix(ev.Signal, "Server: ") {
		v.beyondHeader = c
	}
	// One example of each signal: the same header on every page adds nothing.
	if len(v.Evidence) < 5 && !slices.ContainsFunc(v.Evidence, func(e Evidence) bool { return e.Signal == ev.Signal }) {
		v.Evidence = append(v.Evidence, ev)
	}
}

// Get returns the value, if any evidence names it.
func (p *Profile) Get(dim, name string) (*Value, bool) {
	v, ok := p.values[dim][strings.ToLower(name)]
	return v, ok
}

// Has reports whether the value is known with at least confidence c.
func (p *Profile) Has(dim, name string, c Confidence) bool {
	v, ok := p.Get(dim, name)
	return ok && v.Confidence >= c
}

// Values returns a dimension's values, most confident first.
func (p *Profile) Values(dim string) []*Value {
	var out []*Value
	for _, v := range p.values[dim] {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Confidence != out[j].Confidence {
			return out[i].Confidence > out[j].Confidence
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// certainOther returns a value of dim, other than the names given, known
// with certainty. Behind a proxy, a Server header doesn't count: it may be
// the proxy's.
func (p *Profile) certainOther(dim string, names ...string) *Value {
	for _, v := range p.Values(dim) {
		c := v.Confidence
		if p.proxied && (dim == Server || dim == OS) {
			c = v.beyondHeader
		}
		if c == Certain && !slices.Contains(names, v.Name) {
			return v
		}
	}
	return nil
}

// Proxied reports whether the evidence shows a proxy or CDN in front of the
// origin, and the front and origin tiers, when identified.
func (p *Profile) Proxied() (bool, string, string) {
	if p == nil {
		return false, "", ""
	}
	return p.proxied, p.front, p.origin
}

// SetTiers records what recon.proxy found: the front end and the origin
// (values of the Server or Edge dimension; "" when not identified), and
// whether there's more than one tier.
func (p *Profile) SetTiers(proxied bool, frontDim, front, originDim, origin string) {
	// A proxy (an Edge value) answering as the front end is one, whatever
	// answered the missing page.
	if proxied || (front != "" && frontDim == Edge) {
		p.proxied = true
	}
	if front != "" {
		p.front = front
		p.Add(frontDim, front, Certain, Evidence{Signal: "front end (its answer to a malformed request)"})
	}
	if origin != "" {
		p.origin = origin
		p.Add(originDim, origin, Certain, Evidence{Signal: "origin (its answer to a missing page)"})
	}
}

// Excludes reports whether the profile rules out every one of names in
// dim, and why. It never excludes for lack of evidence:
//
//   - any evidence of one of the names (at any confidence) keeps them in;
//   - OS and Server are exclusive per origin: another value known with
//     certainty excludes the rest (a server behind a detected CDN is not
//     identified by its Server header, so edges do not count);
//   - Language and Framework are not exclusive (sites mix them), but a
//     different one known with certainty, with no sign of these anywhere
//     the scan has looked, excludes them for guesses (wordlist and
//     known-path probes, and checks that need them);
//   - Database is never excluded: an error message from one backend says
//     little about another.
func (p *Profile) Excludes(dim string, names ...string) (bool, string) {
	if p == nil || p.Disabled {
		return false, ""
	}
	for _, n := range names {
		if _, ok := p.Get(dim, n); ok {
			return false, ""
		}
	}
	// Behind a proxy, a server rules others out only when both tiers are
	// identified: one tier's server says nothing of the other's.
	if dim == Server && p.proxied && (p.front == "" || p.origin == "") {
		return false, ""
	}
	switch dim {
	case OS, Server, Language, Framework:
		if v := p.certainOther(dim, names...); v != nil {
			return true, fmt.Sprintf("%s is %s (%s)", dim, v.Name, v.Evidence[0].Signal)
		}
	}
	return false, ""
}

// Summary describes the identified stack in one line, e.g. "nginx, unix,
// php, wordpress, mysql (behind cloudflare)".
func (p *Profile) Summary() string {
	// A server identified as the front end, in front of another, is listed
	// with the edges: "apache (behind nginx)".
	frontServer := p.front != "" && p.origin != "" && p.front != p.origin
	var parts []string
	for _, dim := range []string{Server, OS, Language, Framework, Database} {
		for _, v := range p.Values(dim) {
			if v.Confidence >= Firm && (dim != Server || !frontServer || v.Name != p.front) {
				parts = append(parts, v.Name)
			}
		}
	}
	s := strings.Join(parts, ", ")
	var edges []string
	if frontServer {
		if _, ok := p.Get(Server, p.front); ok {
			edges = append(edges, p.front)
		}
	}
	for _, v := range p.Values(Edge) {
		if !slices.Contains(edges, v.Name) {
			edges = append(edges, v.Name)
		}
	}
	if len(edges) > 0 {
		s = strings.TrimSpace(s + " (behind " + strings.Join(edges, ", ") + ")")
	}
	if s == "" {
		return "unknown"
	}
	return s
}

// Requirement is a technology a check or probe needs: any of Names in
// Dimension.
type Requirement = engine.Requirement

// ParseRequirement reads "dimension:name|name" (dimension defaults to
// language), as used in data files: "php", "language:java",
// "server:nginx", "language:asp|aspnet".
func ParseRequirement(s string) Requirement {
	dim, names, ok := strings.Cut(s, ":")
	if !ok {
		dim, names = Language, s
	}
	return Requirement{Dimension: strings.TrimSpace(dim), Names: strings.Split(strings.TrimSpace(names), "|")}
}

// ExcludesReq is Excludes for a requirement; for one that needs evidence,
// it also excludes when nothing shows any of its names.
func (p *Profile) ExcludesReq(r Requirement) (bool, string) {
	if ex, why := p.Excludes(r.Dimension, r.Names...); ex {
		return ex, why
	}
	if r.Evidence && !p.Shows(r.Dimension, r.Names...) {
		return true, "nothing the scan collected shows it"
	}
	return false, ""
}

// Shows reports whether anything the scan collected shows one of names in
// dim, at any confidence; with --stack off, always.
func (p *Profile) Shows(dim string, names ...string) bool {
	if p == nil || p.Disabled {
		return true
	}
	for _, n := range names {
		if _, ok := p.Get(dim, n); ok {
			return true
		}
	}
	return false
}
