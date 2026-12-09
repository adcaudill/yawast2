package stack

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/software"
	"github.com/adcaudill/yawast2/internal/versions"
)

// versionInfo is what the scan saw of one product's version on the target:
// the most precise version shown, where, and whether another response
// showed a different one.
type versionInfo struct {
	version  versions.Version
	raw      string
	evidence Evidence
	conflict *Evidence
}

// AddVersion records a product's version (as shown, such as "2.4.58" or
// "8.2.12-1ubuntu1"). Versions that agree (one is the other, or a less
// precise form of it, as "2.4" is of "2.4.58") are one; a different one
// makes the version unknown: the site has more than one (load-balanced
// servers, several installs), and no single one can rule a check out.
func (p *Profile) AddVersion(product, raw string, ev Evidence) {
	v, ok := versions.ParseVersion(raw)
	if !ok {
		return
	}
	if p.versions == nil {
		p.versions = map[string]*versionInfo{}
	}
	cur := p.versions[product]
	switch {
	case cur == nil:
		p.versions[product] = &versionInfo{version: v, raw: raw, evidence: ev}
	case agree(cur.version, v):
		if len(v) > len(cur.version) {
			cur.version, cur.raw, cur.evidence = v, raw, ev
		}
	case cur.conflict == nil:
		cur.conflict = &ev
	}
}

// agree reports whether a and b can be the same release: equal on every
// component both have.
func agree(a, b versions.Version) bool {
	return cmpCommon(a, b) == 0
}

// cmpCommon compares a and b on the components both have: a version with
// fewer components stands for its whole line.
func cmpCommon(a, b versions.Version) int {
	n := min(len(a), len(b))
	return versions.Compare(a[:n], b[:n])
}

// installMarkers find where an application a host can run more than once
// is installed: the path before its own directories in the URLs its pages
// use (the host, when absolute, in group 1; the path in group 2).
var installMarkers = map[string]*regexp.Regexp{
	"wordpress": regexp.MustCompile(`(?i)(?:href|src|action)=["'](?:https?://([^/"']+))?(/[^"']*?)wp-(?:content|includes|json|admin)/`),
}

// addInstalls records the install paths of multi-install applications that
// body (a page of host) shows.
func (p *Profile) addInstalls(host string, body []byte) {
	for product, re := range installMarkers {
		for _, m := range re.FindAllSubmatch(body, -1) {
			if len(m[1]) > 0 && host != "" && !strings.EqualFold(string(m[1]), host) {
				continue
			}
			if p.installs == nil {
				p.installs = map[string]map[string]bool{}
			}
			if p.installs[product] == nil {
				p.installs[product] = map[string]bool{}
			}
			p.installs[product][string(m[2])] = true
		}
	}
}

// Version returns a product's version when the target showed one, and only
// one: its parsed form, as shown, and where. An application installed more
// than once on the host (WordPress at /blog/ and /shop/) has no one
// version: one install's says nothing of another's, which may hide it.
func (p *Profile) Version(product string) (versions.Version, string, Evidence, bool) {
	if p == nil {
		return nil, "", Evidence{}, false
	}
	vi := p.versions[product]
	if vi == nil || vi.conflict != nil || len(p.installs[product]) > 1 {
		return nil, "", Evidence{}, false
	}
	// Behind a proxy, a server's version is used only when both tiers are
	// identified, as different servers, and this product is one of them:
	// otherwise the version may be one tier's, and the check aimed at the
	// other.
	if server, ok := serverProducts2[product]; ok && p.proxied {
		if p.front == "" || p.origin == "" || p.front == p.origin || (server != p.front && server != p.origin) {
			return nil, "", Evidence{}, false
		}
	}
	return vi.version, vi.raw, vi.evidence, true
}

// serverProducts2 maps the software keys of servers (whose versions are a
// tier's) to their stack values; "" for a library with no tier of its own.
var serverProducts2 = map[string]string{
	"apache_httpd": "apache", "nginx": "nginx", "apache_tomcat": "tomcat", "iis": "iis", "openssl": "",
}

// VersionConflict returns where a product showed a version other than the
// one Version would give, when it did.
func (p *Profile) VersionConflict(product string) (Evidence, bool) {
	if p == nil || p.versions[product] == nil || p.versions[product].conflict == nil {
		return Evidence{}, false
	}
	return *p.versions[product].conflict, true
}

// Versions describes every product version the target showed, for the
// stack observation: "Apache HTTP Server 2.4.58 (Server: Apache/2.4.58)",
// or, when two differ, both, as not used.
func (p *Profile) Versions() []string {
	if p == nil {
		return nil
	}
	var out []string
	for product, vi := range p.versions {
		name := software.Names[product]
		if name == "" {
			name = product
		}
		s := name + " " + vi.raw + " (" + vi.evidence.Signal + ")"
		if _, _, _, ok := p.Version(product); !ok && vi.conflict == nil && len(p.installs[product]) <= 1 {
			s += ", behind a proxy whose tiers aren't both identified: not used to rule checks out"
		}
		switch {
		case vi.conflict != nil:
			s += ", and another version (" + vi.conflict.Signal + "): not used to rule checks out"
		case len(p.installs[product]) > 1:
			s += fmt.Sprintf(", one of %d installs: not used to rule checks out", len(p.installs[product]))
		}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// inRange reports whether v (a release, or a whole line when it has few
// components) may fall in r: "low - high", "<=high", or "<high".
func inRange(v versions.Version, r string) bool {
	r = strings.TrimSpace(r)
	switch {
	case strings.HasPrefix(r, "<="):
		hi, ok := versions.ParseVersion(strings.TrimSpace(r[2:]))
		return !ok || cmpCommon(v, hi) <= 0
	case strings.HasPrefix(r, "<"):
		hi, ok := versions.ParseVersion(strings.TrimSpace(r[1:]))
		if !ok {
			return true
		}
		// Entirely at or above hi: a release of hi's precision or more that
		// isn't below it, or a line after hi's.
		return cmpCommon(v, hi) <= 0 && (len(v) < len(hi) || versions.Compare(v, hi) < 0)
	}
	lo, hi, ok := strings.Cut(r, " - ")
	if !ok {
		lo, hi = r, r
	}
	l, okl := versions.ParseVersion(strings.TrimSpace(lo))
	h, okh := versions.ParseVersion(strings.TrimSpace(hi))
	if !okl || !okh {
		return true // a range that can't be read rules nothing out
	}
	return cmpCommon(v, l) >= 0 && cmpCommon(v, h) <= 0
}

// ExcludesAffected reports whether the known versions rule out every
// product a check affects, and why. A product whose version is unknown
// (not shown, or shown as more than one) keeps the check in.
func (p *Profile) ExcludesAffected(as []engine.Affected) (bool, string) {
	if p == nil || p.Disabled || len(as) == 0 {
		return false, ""
	}
	var whys []string
	for _, a := range as {
		v, raw, ev, ok := p.Version(a.Product)
		if !ok {
			return false, ""
		}
		for _, r := range a.Versions {
			if inRange(v, r) {
				return false, ""
			}
		}
		name := software.Names[a.Product]
		if name == "" {
			name = a.Product
		}
		whys = append(whys, fmt.Sprintf("affects %s %s, and the target's is %s (%s)", name, strings.Join(a.Versions, ", "), raw, ev.Signal))
	}
	return true, strings.Join(whys, "; ")
}

// addDetection records a version software.Identify found.
func (p *Profile) addDetection(d software.Detection, url string) {
	sig := d.Raw
	switch {
	case strings.HasSuffix(d.Source, " header"):
		if h := strings.TrimSuffix(d.Source, " header") + ": "; !strings.HasPrefix(d.Raw, h) {
			sig = h + d.Raw
		}
	case d.Source != "":
		sig += " (" + d.Source + ")"
	}
	p.AddVersion(d.Product, d.Version, Evidence{Signal: sig, URL: url})
}

func init() {
	engine.SetVersionApplicability(func(env *engine.Env, as []engine.Affected) (bool, string) {
		return Of(env).ExcludesAffected(as)
	})
}
