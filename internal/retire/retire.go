// Package retire identifies JavaScript libraries and their known
// vulnerabilities using the Retire.js repository
// (https://github.com/RetireJS/retire.js, Apache-2.0; see LICENSE).
//
// It ports Retire.js's matching (node/lib/retire.js): uri, filename,
// filecontent, filecontentreplace, and hash extractors, the hash-lookalike
// filter, and its version comparison. The "func" and "ast" extractors need a
// JavaScript engine and are not supported.
package retire

import (
	"context"
	"crypto/sha1" //nolint:gosec // Retire.js identifies files by SHA-1
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/adcaudill/yawast2/internal/datafile"
	"github.com/adcaudill/yawast2/pkg/finding"
)

//go:embed jsrepository.json
var embedded []byte

// SourceURL is the repository file the Retire.js CLI uses.
const SourceURL = "https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v5.json"

// versionPattern replaces §§version§§, as Retire.js does.
const versionPattern = `[0-9][0-9.a-z_\-]+`

// Vulnerability is a known issue affecting a version range.
type Vulnerability struct {
	AtOrAbove   string         `json:"atOrAbove"`
	Below       string         `json:"below"`
	Excludes    []string       `json:"excludes"`
	Severity    string         `json:"severity"`
	CWE         []string       `json:"cwe"`
	Identifiers map[string]any `json:"identifiers"`
	Info        []string       `json:"info"`
}

// Summary returns the vulnerability's summary, if any.
func (v Vulnerability) Summary() string {
	s, _ := v.Identifiers["summary"].(string)
	return s
}

// IDs returns CVE, GHSA, and other identifiers, CVEs first.
func (v Vulnerability) IDs() []string {
	var out []string
	if cves, ok := v.Identifiers["CVE"].([]any); ok {
		for _, c := range cves {
			if s, ok := c.(string); ok {
				out = append(out, s)
			}
		}
	}
	for _, k := range []string{"githubID", "issue", "bug", "pr", "retid"} {
		if s, ok := v.Identifiers[k].(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

type component struct {
	name     string
	vulns    []Vulnerability
	uri      []*regexp.Regexp
	filename []*regexp.Regexp
	content  []*regexp.Regexp
	replace  []replacer
	hashes   map[string]string
}

type replacer struct {
	re   *regexp.Regexp
	repl string
}

// Repo is a parsed Retire.js repository.
type Repo struct {
	components []component
	// Skipped lists extractor patterns Go's regexp engine cannot compile
	// (for example, lookbehind).
	Skipped []string
	Source  finding.DataSource
}

var (
	embeddedOnce sync.Once
	embeddedRepo *Repo
	embeddedErr  error
)

// Embedded returns the repository compiled into the binary (parsed once).
func Embedded() (*Repo, error) {
	embeddedOnce.Do(func() { embeddedRepo, embeddedErr = Parse(embedded, "embedded") })
	return embeddedRepo, embeddedErr
}

// Load reads a repository from "embedded" (or ""), "latest" (SourceURL), a
// file path, or an http(s) URL.
func Load(ctx context.Context, spec string) (*Repo, error) {
	switch spec {
	case "", "embedded":
		return Embedded()
	case "latest":
		spec = SourceURL
	}
	data, err := datafile.Read(ctx, spec, 8<<20)
	if err != nil {
		return nil, fmt.Errorf("retire.js data: %w", err)
	}
	return Parse(data, spec)
}

// Parse loads a Retire.js repository (jsrepository-v5.json format).
func Parse(data []byte, origin string) (*Repo, error) {
	var raw map[string]struct {
		Vulnerabilities []Vulnerability `json:"vulnerabilities"`
		Extractors      struct {
			URI         []string          `json:"uri"`
			Filename    []string          `json:"filename"`
			FileContent []string          `json:"filecontent"`
			Replace     []string          `json:"filecontentreplace"`
			Hashes      map[string]string `json:"hashes"`
		} `json:"extractors"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("retire repository: %w", err)
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("retire repository: no components")
	}
	r := &Repo{}
	names := make([]string, 0, len(raw))
	for name := range raw {
		names = append(names, name)
	}
	sort.Strings(names)
	compile := func(name, kind, p string) *regexp.Regexp {
		p = strings.ReplaceAll(p, "§§version§§", versionPattern)
		// RE2 caps repeat counts at 1000. Widening {m,n} to {m,} keeps every
		// match the pattern had (the rest of the pattern must still match).
		p = bigRepeat.ReplaceAllStringFunc(p, func(m string) string {
			sm := bigRepeat.FindStringSubmatch(m)
			return "{" + sm[1] + ",}"
		})
		re, err := regexp.Compile(p)
		if err != nil {
			r.Skipped = append(r.Skipped, name+" "+kind+": "+p)
			return nil
		}
		return re
	}
	for _, name := range names {
		if name == "retire-example" {
			continue
		}
		e := raw[name].Extractors
		c := component{name: name, vulns: raw[name].Vulnerabilities, hashes: e.Hashes}
		for _, p := range e.URI {
			if re := compile(name, "uri", p); re != nil {
				c.uri = append(c.uri, re)
			}
		}
		for _, p := range e.Filename {
			// Retire.js matches filenames whole: ^regex$ on the last path segment.
			if re := compile(name, "filename", "^"+p+"$"); re != nil {
				c.filename = append(c.filename, re)
			}
		}
		for _, p := range e.FileContent {
			if re := compile(name, "filecontent", p); re != nil {
				c.content = append(c.content, re)
			}
		}
		for _, p := range e.Replace {
			// Format: /regex/replacement/ with $1-style references.
			m := replaceFormat.FindStringSubmatch(p)
			if m == nil {
				r.Skipped = append(r.Skipped, name+" filecontentreplace: "+p)
				continue
			}
			if re := compile(name, "filecontentreplace", m[1]); re != nil {
				c.replace = append(c.replace, replacer{re: re, repl: dollarRef.ReplaceAllString(m[2], "$${$1}")})
			}
		}
		r.components = append(r.components, c)
	}
	sum := sha256.Sum256(data)
	r.Source = finding.DataSource{Name: "retire.js", Origin: origin, Version: "sha256:" + hex.EncodeToString(sum[:])[:16]}
	return r, nil
}

var (
	replaceFormat = regexp.MustCompile(`^/(.*[^\\])/([^/]+)/$`)
	dollarRef     = regexp.MustCompile(`\$(\d+)`)
	hashLike      = regexp.MustCompile(`^[0-9a-f]{7,}$`)
	minSuffix     = regexp.MustCompile(`(\.|-)min$`)
	bigRepeat     = regexp.MustCompile(`\{(\d{1,3}),\d{4,}\}`)
)

// Detection is a library version found in a script.
type Detection struct {
	Component string
	Version   string
	Method    string // uri, filename, filecontent, filecontentreplace, hash
	Vulns     []Vulnerability
}

// MaxSeverity returns the highest severity among the detection's
// vulnerabilities ("high", "medium", "low"), or "" if none.
func (d Detection) MaxSeverity() string {
	rank := map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}
	best := ""
	for _, v := range d.Vulns {
		if rank[strings.ToLower(v.Severity)] > rank[best] {
			best = strings.ToLower(v.Severity)
		}
	}
	return best
}

func looksLikeHash(v string) bool { return hashLike.MatchString(minSuffix.ReplaceAllString(v, "")) }

// ScanURL checks a script URL with the uri and filename extractors.
func (r *Repo) ScanURL(rawURL string) []Detection {
	var out []Detection
	path := rawURL
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	file := path[strings.LastIndexAny(path, `/\`)+1:]
	for _, c := range r.components {
		for _, re := range c.uri {
			for _, m := range re.FindAllStringSubmatch(rawURL, -1) {
				if len(m) > 1 && !looksLikeHash(m[1]) {
					out = append(out, Detection{Component: c.name, Version: m[1], Method: "uri"})
				}
			}
		}
		for _, re := range c.filename {
			if m := re.FindStringSubmatch(file); len(m) > 1 && !looksLikeHash(m[1]) {
				out = append(out, Detection{Component: c.name, Version: m[1], Method: "filename"})
			}
		}
	}
	return r.check(out)
}

// ScanContent checks script content: filecontent extractors, then
// filecontentreplace if none matched, then the SHA-1 hash.
func (r *Repo) ScanContent(content []byte) []Detection { return r.scanContent(content, false) }

// ScanPrefix checks the start of a script too large to read whole (a
// bundle): the extractors, which find the banners libraries begin with,
// but not the hash, and nothing that runs into the end of the prefix (a
// version cut short).
func (r *Repo) ScanPrefix(prefix []byte) []Detection { return r.scanContent(prefix, true) }

// prefixMargin is how close to a prefix's end a match must not reach.
const prefixMargin = 64

func (r *Repo) scanContent(content []byte, prefix bool) []Detection {
	text := strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(string(content))
	limit := len(text)
	if prefix {
		limit -= prefixMargin
	}
	var out []Detection
	for _, c := range r.components {
		for _, re := range c.content {
			for _, loc := range re.FindAllStringSubmatchIndex(text, -1) {
				if loc[1] > limit {
					continue
				}
				m := make([]string, len(loc)/2)
				for i := range m {
					if loc[2*i] >= 0 {
						m[i] = text[loc[2*i]:loc[2*i+1]]
					}
				}
				if len(m) > 1 {
					out = append(out, Detection{Component: c.name, Version: m[1], Method: "filecontent"})
				}
			}
		}
	}
	if len(out) == 0 {
		for _, c := range r.components {
			for _, rp := range c.replace {
				for _, loc := range rp.re.FindAllStringIndex(text, -1) {
					if loc[1] > limit {
						continue
					}
					match := text[loc[0]:loc[1]]
					v := rp.re.ReplaceAllString(match, rp.repl)
					out = append(out, Detection{Component: c.name, Version: v, Method: "filecontentreplace"})
				}
			}
		}
	}
	if len(out) == 0 && !prefix {
		sum := sha1.Sum([]byte(text)) //nolint:gosec // Retire.js identifies files by SHA-1
		h := hex.EncodeToString(sum[:])
		for _, c := range r.components {
			if v, ok := c.hashes[h]; ok {
				out = append(out, Detection{Component: c.name, Version: v, Method: "hash"})
				break
			}
		}
	}
	return r.check(out)
}

// check removes ".min"/"-min" suffixes and duplicates, and attaches the
// vulnerabilities affecting each version.
func (r *Repo) check(ds []Detection) []Detection {
	seen := map[string]bool{}
	var out []Detection
	for _, d := range ds {
		d.Version = minSuffix.ReplaceAllString(d.Version, "")
		k := d.Component + " " + d.Version
		if seen[k] {
			continue
		}
		seen[k] = true
		for _, c := range r.components {
			if c.name != d.Component {
				continue
			}
			for _, v := range c.vulns {
				if v.Below != "" && IsAtOrAbove(d.Version, v.Below) {
					continue
				}
				if v.AtOrAbove != "" && !IsAtOrAbove(d.Version, v.AtOrAbove) {
					continue
				}
				if slices.Contains(v.Excludes, d.Version) {
					continue
				}
				d.Vulns = append(d.Vulns, v)
			}
		}
		out = append(out, d)
	}
	return out
}

var versionSplit = regexp.MustCompile(`[.\-+]`)

// IsAtOrAbove reports whether v1 >= v2, using Retire.js's comparison:
// components split on ".", "-", and "+"; numeric components compare as
// numbers and rank above non-numeric ones (so "1.0.0" > "1.0.0-rc1");
// missing components count as 0.
func IsAtOrAbove(v1, v2 string) bool {
	a, b := versionSplit.Split(v1, -1), versionSplit.Split(v2, -1)
	for i := 0; i < max(len(a), len(b)); i++ {
		x, xNum := comparable(a, i)
		y, yNum := comparable(b, i)
		if xNum != yNum {
			return xNum
		}
		if xNum {
			xi, _ := strconv.Atoi(x)
			yi, _ := strconv.Atoi(y)
			if xi != yi {
				return xi > yi
			}
			continue
		}
		if x != y {
			return x > y
		}
	}
	return true
}

var digits = regexp.MustCompile(`^[0-9]+$`)

func comparable(parts []string, i int) (string, bool) {
	if i >= len(parts) {
		return "0", true
	}
	return parts[i], digits.MatchString(parts[i])
}
