// Package versions decides whether detected software versions are current,
// using data from https://github.com/adcaudill/current_versions.
//
// A snapshot of the data is embedded so scans are reproducible and work
// offline; it is refreshed by a scheduled workflow. Callers may load newer
// data from a file or URL instead.
package versions

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/datafile"
	"github.com/adcaudill/yawast2/pkg/finding"
)

//go:embed current_versions.json
var embedded []byte

// LatestURL is the canonical location of the data.
const LatestURL = "https://raw.githubusercontent.com/adcaudill/current_versions/main/current_versions.json"

// DB holds current-version data. It is immutable and safe for concurrent use.
type DB struct {
	software map[string]map[string]string
	Source   finding.DataSource
}

// Embedded returns the snapshot compiled into the binary.
func Embedded() (*DB, error) { return Parse(embedded, "embedded") }

// Parse loads data in the current_versions.json format.
func Parse(data []byte, origin string) (*DB, error) {
	var doc struct {
		Software map[string]map[string]string `json:"software"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("version data: %w", err)
	}
	if len(doc.Software) == 0 {
		return nil, errors.New("version data: no software entries")
	}
	for name, branches := range doc.Software {
		if _, ok := ParseVersion(branches["latest"]); !ok {
			return nil, fmt.Errorf("version data: %s has no valid latest version", name)
		}
	}
	sum := sha256.Sum256(data)
	return &DB{
		software: doc.Software,
		Source: finding.DataSource{
			Name:    "current_versions",
			Origin:  origin,
			Version: "sha256:" + hex.EncodeToString(sum[:])[:16],
		},
	}, nil
}

// Load reads data from a file path, an http(s) URL, or "latest" (the
// canonical URL). An empty spec returns the embedded snapshot.
func Load(ctx context.Context, spec string) (*DB, error) {
	switch spec {
	case "", "embedded":
		return Embedded()
	case "latest":
		spec = LatestURL
	}
	data, err := datafile.Read(ctx, spec, 1<<20)
	if err != nil {
		return nil, err
	}
	return Parse(data, spec)
}

// Version is a dotted numeric version.
type Version []int

var versionPrefix = regexp.MustCompile(`^v?(\d+(?:\.\d+)*)`)

// ParseVersion parses the leading dotted-numeric part of s, ignoring
// suffixes such as "-1ubuntu4" or "p1".
func ParseVersion(s string) (Version, bool) {
	m := versionPrefix.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return nil, false
	}
	var v Version
	for _, part := range strings.Split(m[1], ".") {
		n, err := strconv.Atoi(part)
		if err != nil {
			return nil, false
		}
		v = append(v, n)
	}
	return v, true
}

// Compare returns -1, 0, or 1. Missing components count as zero.
func Compare(a, b Version) int {
	for i := 0; i < max(len(a), len(b)); i++ {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		switch {
		case x < y:
			return -1
		case x > y:
			return 1
		}
	}
	return 0
}

// Branch returns the major.minor release line of v.
func (v Version) Branch() string {
	switch len(v) {
	case 0:
		return ""
	case 1:
		return strconv.Itoa(v[0]) + ".0"
	}
	return strconv.Itoa(v[0]) + "." + strconv.Itoa(v[1])
}

func (v Version) String() string {
	parts := make([]string, len(v))
	for i, n := range v {
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, ".")
}

// Status is the outcome of a version check.
type Status int

const (
	// Unknown: the product is not in the data, the version is newer than
	// the data, or currency cannot be judged.
	Unknown Status = iota
	Current
	// Outdated: behind the latest release of a maintained line.
	Outdated
	// Unsupported: the release line no longer receives updates.
	Unsupported
)

func (s Status) String() string {
	return [...]string{"unknown", "current", "outdated", "unsupported"}[s]
}

// Result describes a version check.
type Result struct {
	Status Status
	// Latest is the version to upgrade to: the latest of the same line when
	// it is maintained, otherwise the product's latest release.
	Latest string
	// Reason explains the decision.
	Reason string
}

// olderLine says how to treat a release line older than "latest" for
// products whose data lists only "latest".
type olderLine int

const (
	olderUnsupported olderLine = iota // only the latest line is maintained
	olderOutdated                     // older lines may still get fixes; just behind
)

// policies hold vendor release practices the data does not encode.
var policies = map[string]struct {
	older olderLine
	// stableLine reports whether a line older than latest is a maintained
	// stable line whose latest patch the data does not record.
	stableLine func(v, latest Version) bool
}{
	"apache_httpd": {older: olderUnsupported},
	// nginx: odd minors are mainline, the preceding even minor is stable.
	// Current data lists both lines explicitly; this covers older data that
	// recorded only mainline.
	"nginx": {older: olderUnsupported, stableLine: func(v, latest Version) bool {
		return len(v) >= 2 && len(latest) >= 2 && v[0] == latest[0] && latest[1]%2 == 1 && v[1] == latest[1]-1
	}},
	// OpenSSH and Dropbear maintain only their latest release, but older
	// ones in distributions get backported fixes: behind, not abandoned.
	"openssh":  {older: olderOutdated},
	"dropbear": {older: olderOutdated},
	// WordPress backports security fixes to older branches.
	"wordpress": {older: olderOutdated},
	// Jenkins weekly releases are a single line (2.594, 2.595, ...): an
	// older weekly is behind, not on an abandoned line.
	"jenkins_weekly": {older: olderOutdated},
}

// sameLine reports whether a data key (a release line, "2.4") names the
// line of release bv: a maintained line, not one mapped to another.
func sameLine(key string, bv Version) bool { return key == bv.Branch() }

// Check compares version against the data for product (a key such as
// "apache_httpd").
func (db *DB) Check(product, version string) Result {
	branches, ok := db.software[product]
	if !ok {
		return Result{Status: Unknown, Reason: "product not in version data"}
	}
	v, ok := ParseVersion(version)
	if !ok {
		return Result{Status: Unknown, Reason: "unparseable version"}
	}
	latest, _ := ParseVersion(branches["latest"])
	if Compare(v, latest) > 0 {
		return Result{Status: Unknown, Latest: latest.String(), Reason: "newer than the version data"}
	}
	// A banner with only a major version (Apache/2, ServerTokens Major)
	// says nothing about currency while that major has a maintained line.
	if len(v) == 1 {
		for key, rel := range branches {
			if bv, ok := ParseVersion(rel); ok && bv[0] == v[0] && (key == "latest" || sameLine(key, bv)) {
				return Result{Status: Unknown, Latest: latest.String(),
					Reason: fmt.Sprintf("the version shows only its major version (%d), which has maintained releases", v[0])}
			}
		}
	}
	// A banner with fewer components than the release (Apache/2.4,
	// ServerTokens Minor) can't be told apart from that release.
	partial := func(target Version) *Result {
		if len(v) < len(target) && Compare(v, target[:len(v)]) == 0 {
			return &Result{Status: Unknown, Latest: target.String(),
				Reason: fmt.Sprintf("the version shows only %s; the latest %s release is %s", v, v.Branch(), target)}
		}
		return nil
	}

	if target, ok := branches[v.Branch()]; ok {
		tv, _ := ParseVersion(target)
		if tv.Branch() != v.Branch() {
			// The line maps to a different one: it is end of life.
			return Result{Status: Unsupported, Latest: target,
				Reason: fmt.Sprintf("the %s line is no longer maintained; the upgrade path is %s", v.Branch(), target)}
		}
		if r := partial(tv); r != nil {
			return *r
		}
		if Compare(v, tv) < 0 {
			return Result{Status: Outdated, Latest: target, Reason: fmt.Sprintf("the latest %s release is %s", v.Branch(), target)}
		}
		return Result{Status: Current, Latest: target}
	}

	if v.Branch() == latest.Branch() {
		if r := partial(latest); r != nil {
			return *r
		}
		if Compare(v, latest) < 0 {
			return Result{Status: Outdated, Latest: latest.String(), Reason: "the latest release is " + latest.String()}
		}
		return Result{Status: Current, Latest: latest.String()}
	}

	// An older line not listed in the data.
	if len(branches) > 1 {
		// The data lists maintained lines explicitly; this one is not.
		return Result{Status: Unsupported, Latest: latest.String(),
			Reason: fmt.Sprintf("the %s line is no longer maintained; the latest release is %s", v.Branch(), latest.String())}
	}
	pol := policies[product]
	if pol.stableLine != nil && pol.stableLine(v, latest) {
		return Result{Status: Unknown, Latest: latest.String(),
			Reason: fmt.Sprintf("%s is a maintained stable line; its latest patch is not in the version data", v.Branch())}
	}
	if pol.older == olderOutdated {
		return Result{Status: Outdated, Latest: latest.String(), Reason: "the latest release is " + latest.String()}
	}
	return Result{Status: Unsupported, Latest: latest.String(),
		Reason: fmt.Sprintf("the %s line is no longer maintained; the latest release is %s", v.Branch(), latest.String())}
}
