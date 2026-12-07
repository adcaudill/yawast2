package web

import (
	"context"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(DirListing{}) }

const ruleDirListing = "http.files.directory-listing"

// maxListingProbes bounds the directories requested that the scan has not
// already fetched.
const maxListingProbes = 100

// listingSignatures identify server-generated directory listings. Each
// matches markup a server produces, not prose about listings.
var listingSignatures = []struct {
	server string
	re     *regexp.Regexp
}{
	// Apache, nginx autoindex, lighttpd, LiteSpeed.
	{"apache/nginx", regexp.MustCompile(`(?i)<title>\s*Index of /[^<]*</title>`)},
	{"iis", regexp.MustCompile(`(?i)<pre>\s*<a href="[^"]*">\[To Parent Directory\]</a>|` +
		`\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2} [AP]M\s+(?:&lt;dir&gt;|\d+) <a href=`)},
	// Case-sensitive: Tomcat's and Python's titles differ only in case.
	// Tomcat 9 and later encode the slashes: "[&#47;files&#47;]".
	{"tomcat", regexp.MustCompile(`<(?i:title)>\s*Directory Listing For \[(?:/|&#47;)`)},
	{"python", regexp.MustCompile(`<(?i:title)>\s*Directory listing for /`)},
	{"jetty", regexp.MustCompile(`(?i)<title>\s*Directory: /`)},
	{"node serve-index", regexp.MustCompile(`(?i)<title>\s*listing directory /`)},
	{"go", regexp.MustCompile(`^(?:<!doctype html>\s*<meta name="viewport"[^>]*>\s*)?<pre>\s*<a href="[^"]+">`)},
}

// listingServer returns the kind of server that generated ex's directory
// listing, or "" if ex is not one.
func listingServer(ex *httpx.Exchange) string {
	if ex.Response.StatusCode != http.StatusOK || !isHTMLOrUntyped(ex) {
		return ""
	}
	for _, s := range listingSignatures {
		if s.re.Match(ex.Body) {
			return s.server
		}
	}
	return ""
}

func isHTMLOrUntyped(ex *httpx.Exchange) bool {
	ct := ex.Response.Header.Get("Content-Type")
	return ct == "" || strings.Contains(strings.ToLower(ct), "html")
}

// DirListing finds directory listings: on every page the scan collected
// (crawled pages, discovered files, wordlist hits), and by requesting the
// parent directories of crawled pages that were not fetched, shallowest
// first, up to 100.
type DirListing struct{}

func (DirListing) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.directory-listing",
		Name: "Directory listing",
		Description: "Looks for server-generated directory listings on collected pages and on the directories " +
			"of crawled pages.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"files", "disclosure"},
		Rules:         []string{ruleDirListing},
	}
}

func (DirListing) Run(ctx context.Context, env *engine.Env) error {
	collected := pages(env)
	for _, h := range engine.Slice(env.KB, facts.WordlistHits) {
		collected = append(collected, h.Exchange)
	}

	fetched := map[string]bool{}
	dirs := map[string]bool{}
	for _, ex := range collected {
		u := ex.Request.URL
		if !sameHost(env.Target, u) {
			continue
		}
		fetched[u.Path] = true
		for d := path.Dir(u.Path); d != "/" && d != "."; d = path.Dir(d) {
			dirs[d+"/"] = true
		}
	}
	var probes []string
	for d := range dirs {
		if !fetched[d] {
			probes = append(probes, d)
		}
	}
	sort.Slice(probes, func(i, j int) bool {
		di, dj := strings.Count(probes[i], "/"), strings.Count(probes[j], "/")
		if di != dj {
			return di < dj
		}
		return probes[i] < probes[j]
	})
	if len(probes) > maxListingProbes {
		env.Note("checked " + strconv.Itoa(maxListingProbes) + " of " + strconv.Itoa(len(probes)) +
			" unfetched directories of crawled pages for listings (the shallowest first)")
		probes = probes[:maxListingProbes]
	}
	origin := &url.URL{Scheme: env.Target.Scheme, Host: env.Target.Host}
	for _, p := range probes {
		if err := ctx.Err(); err != nil {
			return err
		}
		ex, err := env.HTTP.Get(ctx, origin.ResolveReference(&url.URL{Path: p}).String())
		if err != nil {
			continue
		}
		collected = append(collected, ex)
	}

	reported := map[string]bool{}
	for _, ex := range collected {
		server := listingServer(ex)
		p := ex.Request.URL.Path
		if server == "" || reported[p] {
			continue
		}
		reported[p] = true
		ev := ex.Evidence()
		ev.Data = map[string]string{"server": server, "entries": strconv.Itoa(countEntries(ex.Body))}
		env.Emit(finding.Finding{
			RuleID:     ruleDirListing,
			Confidence: finding.ConfidenceCertain,
			Location:   finding.Location{URL: ex.Request.URL.String(), Method: http.MethodGet},
			Key:        p,
			Evidence:   ev,
		})
	}
	return nil
}

var listingLink = regexp.MustCompile(`(?i)<a href="([^"?#][^"]*)"`)

// countEntries approximates the number of entries in a listing: links other
// than to the parent directory or the root (sort links start with "?").
func countEntries(body []byte) int {
	n := 0
	for _, m := range listingLink.FindAllSubmatch(body, -1) {
		switch string(m[1]) {
		case "../", "..", "/":
		default:
			n++
		}
	}
	return n
}

func sameHost(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}
