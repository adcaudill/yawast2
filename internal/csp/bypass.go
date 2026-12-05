package csp

import (
	"net/url"
	"sort"
	"strings"
)

// Bypass is an allowlisted script source that lets an attacker who can
// inject markup run script anyway.
type Bypass struct {
	Source string // the policy's source expression
	Host   string // the host it allows that offers the bypass
	Reason string
}

// gadget hosts serve something that turns injected markup into script.
var gadgetHosts = map[string]string{
	// AngularJS: an allowlisted copy runs template expressions in injected
	// markup ({{constructor.constructor('...')()}}).
	"ajax.googleapis.com":  "hosts AngularJS, whose templates in injected markup run script",
	"code.angularjs.org":   "hosts AngularJS, whose templates in injected markup run script",
	"www.gstatic.com":      "hosts AngularJS builds",
	"cdnjs.cloudflare.com": "hosts AngularJS (and other libraries with script gadgets)",
	"ajax.aspnetcdn.com":   "hosts Knockout and AngularJS, whose bindings in injected markup run script",
	// Package CDNs: any npm package or repository file, AngularJS included.
	"cdn.jsdelivr.net": "serves any npm package or GitHub file as script",
	"unpkg.com":        "serves any npm package as script",
	"esm.sh":           "serves any npm package as script",
	"cdn.skypack.dev":  "serves any npm package as script",
	"raw.githack.com":  "serves any GitHub file as script",
	// JSONP: a callback parameter makes the response call code of the
	// attacker's choosing.
	"www.google.com":      "has JSONP endpoints (a callback parameter names the code to run)",
	"accounts.google.com": "has JSONP endpoints (a callback parameter names the code to run)",
	"apis.google.com":     "has JSONP endpoints (an onload parameter names the code to run)",
	"www.googleapis.com":  "has JSONP endpoints (a callback parameter names the code to run)",
	"maps.googleapis.com": "has JSONP endpoints (a callback parameter names the code to run)",
	"graph.facebook.com":  "has JSONP endpoints (a callback parameter names the code to run)",
	"api.github.com":      "has JSONP endpoints (a callback parameter names the code to run)",
	"api.flickr.com":      "has JSONP endpoints (a jsoncallback parameter names the code to run)",
}

// userContentSuffixes are domains where anyone can host files: allowing a
// wildcard under them (or, for most, the bare host) allows anyone's script.
var userContentSuffixes = map[string]string{
	"s3.amazonaws.com":       "anyone can host files on Amazon S3",
	"amazonaws.com":          "anyone can host files on AWS",
	"cloudfront.net":         "anyone can serve files from CloudFront",
	"storage.googleapis.com": "anyone can host files on Google Cloud Storage",
	"googleusercontent.com":  "serves user content",
	"github.io":              "anyone can publish GitHub Pages",
	"githubusercontent.com":  "serves user content from GitHub",
	"herokuapp.com":          "anyone can host an app on Heroku",
	"azurewebsites.net":      "anyone can host an app on Azure",
	"blob.core.windows.net":  "anyone can host files on Azure Storage",
	"appspot.com":            "anyone can host an app on App Engine",
	"firebaseapp.com":        "anyone can host on Firebase",
	"web.app":                "anyone can host on Firebase",
	"netlify.app":            "anyone can host on Netlify",
	"vercel.app":             "anyone can host on Vercel",
	"pages.dev":              "anyone can host on Cloudflare Pages",
	"workers.dev":            "anyone can host on Cloudflare Workers",
	"glitch.me":              "anyone can host on Glitch",
	"surge.sh":               "anyone can host on Surge",
}

// sourceHost returns the host pattern of a host source ("*.example.com",
// "cdn.example.com"), without scheme, port, or path.
func sourceHost(src string) string {
	s := src
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, ":"); i >= 0 {
		s = s[:i]
	}
	return strings.ToLower(s)
}

// covers reports whether host pattern pat matches host.
func covers(pat, host string) bool {
	if rest, ok := strings.CutPrefix(pat, "*."); ok {
		return strings.HasSuffix(host, "."+rest)
	}
	return pat == host
}

// Bypasses returns the policy's allowlisted sources that offer known
// bypasses: hosts with AngularJS or JSONP gadgets, and wildcards over
// domains where anyone can host files.
func (p *Policy) Bypasses() []Bypass {
	var out []Bypass
	for _, src := range p.HostSources() {
		if pathRestricted(src) {
			continue // only that path is allowed, not the host's gadgets
		}
		pat := sourceHost(src)
		if pat == "" {
			continue
		}
		if u, err := url.Parse("https://" + strings.TrimPrefix(pat, "*.")); err != nil || u.Host == "" {
			continue
		}
		found := false
		for _, host := range sortedKeys(gadgetHosts) {
			if covers(pat, host) {
				out = append(out, Bypass{Source: src, Host: host, Reason: gadgetHosts[host]})
				found = true
				break
			}
		}
		if found {
			continue
		}
		base := strings.TrimPrefix(pat, "*.")
		for _, suffix := range sortedKeys(userContentSuffixes) {
			if base == suffix || strings.HasSuffix(base, "."+suffix) {
				out = append(out, Bypass{Source: src, Host: pat, Reason: userContentSuffixes[suffix]})
				break
			}
		}
	}
	return out
}

// sortedKeys returns m's keys, longest (most specific) first, then
// alphabetically, so matches are deterministic.
func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) != len(keys[j]) {
			return len(keys[i]) > len(keys[j])
		}
		return keys[i] < keys[j]
	})
	return keys
}

// pathRestricted reports whether a host source names a path beyond "/":
// it then allows only that path (or directory), not the rest of the host.
func pathRestricted(src string) bool {
	s := src
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	i := strings.Index(s, "/")
	return i >= 0 && len(s) > i+1
}
