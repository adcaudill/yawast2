package web

import (
	"bytes"
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(RangeAmplification{}) }

const ruleRangeAmplified = "http.range.amplified"

const (
	// rangeParts is how many overlapping ranges the probe asks for, and
	// rangeFactor how many times the file's size the answer must be.
	rangeParts  = 20
	rangeFactor = 10
	// maxRangeFile bounds the file probed, so the answer stays small.
	maxRangeFile = 64 << 10
	// maxRangeCandidates bounds the files fetched to find one small enough.
	maxRangeCandidates = 5
)

// RangeAmplification asks a small static file of the site's for the same
// bytes many times over in one Range header (bytes=0-,0-,...): a server
// that answers each range, rather than merging them or refusing, sends
// many times the file for one request, and amplifies a denial of service
// (Rack's Rack::Files before 2.2.8.1, 3.0.9.1: CVE-2024-26141; Apache
// httpd's "Apache Killer", CVE-2011-3192). One request, for a file of 64 KB
// at most: the answer is at most 20 times that.
type RangeAmplification struct{}

func (RangeAmplification) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.range-amplification",
		Name: "Overlapping byte ranges answered in full",
		Description: "Asks a small static file for the whole file 20 times in one Range header: a multipart answer " +
			"many times the file's size means overlapping ranges aren't merged or refused.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"headers", "dos"},
		Rules:         []string{ruleRangeAmplified},
	}
}

func (RangeAmplification) Run(ctx context.Context, env *engine.Env) error {
	for _, u := range rangeCandidates(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		plain, err := env.HTTP.Get(ctx, u)
		if err != nil || plain.Response.StatusCode != http.StatusOK || len(plain.Body) == 0 || len(plain.Body) > maxRangeFile ||
			plain.Truncated {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil
		}
		ranges := "bytes=" + strings.TrimSuffix(strings.Repeat("0-,", rangeParts), ",")
		req.Header.Set("Range", ranges)
		ex, err := env.HTTP.Do(req)
		if err != nil {
			return nil
		}
		if ex.Response.StatusCode != http.StatusPartialContent ||
			!strings.Contains(strings.ToLower(ex.Response.Header.Get("Content-Type")), "multipart/byteranges") ||
			len(ex.Body) < rangeFactor*len(plain.Body) {
			return nil // one file says how the server answers: merged, refused, or the file once
		}
		parts := bytes.Count(ex.Body, []byte("Content-Range:")) + bytes.Count(ex.Body, []byte("content-range:"))
		ev := ex.Evidence()
		ev.Payload = "Range: " + ranges
		ev.Data = map[string]string{"file_bytes": strconv.Itoa(len(plain.Body)), "answer_bytes": strconv.Itoa(len(ex.Body)),
			"parts": strconv.Itoa(parts),
			"shown": "the whole file asked for " + strconv.Itoa(rangeParts) + " times in one Range header was sent " +
				strconv.Itoa(parts) + " times (" + strconv.Itoa(len(ex.Body)) + " bytes for a " +
				strconv.Itoa(len(plain.Body)) + "-byte file): overlapping ranges aren't merged or refused",
			"cve": "CVE-2024-26141 (Rack before 2.2.8.1, 3.0.9.1) or CVE-2011-3192 (Apache httpd before 2.2.20) when the server is one of them"}
		env.Emit(finding.Finding{RuleID: ruleRangeAmplified, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: u, Method: http.MethodGet, Parameter: "Range", ParameterIn: "header"}, Evidence: ev})
		return nil
	}
	return nil
}

// rangeCandidates are static files of the site's: pages fetched that are
// files (by extension), then files pages link to (stylesheets, scripts,
// images).
func rangeCandidates(env *engine.Env) []string {
	var out []string
	seen := map[string]bool{}
	add := func(u string) {
		if !seen[u] && len(out) < maxRangeCandidates {
			seen[u] = true
			out = append(out, u)
		}
	}
	for _, ex := range pages(env) {
		if u := ex.Request.URL; sameHost(env.Target, u) && staticFile.MatchString(u.Path) && u.RawQuery == "" {
			add(u.String())
		}
	}
	for _, ex := range pages(env) {
		links, _ := htmlx.Parse(ex.Request.URL, ex.Body)
		for _, l := range links {
			if sameHost(env.Target, l) && staticFile.MatchString(l.Path) {
				c := *l
				c.RawQuery, c.Fragment = "", ""
				add(c.String())
			}
		}
	}
	return out
}
