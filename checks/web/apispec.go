package web

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(APISpec{}) }

const (
	ruleUndocumentedField  = "http.api.undocumented-field"
	ruleOldVersion         = "http.api.old-version"
	ruleOldVersionNoAuth   = "http.api.old-version-unauthenticated"
	maxSpecResponses       = 40 // operations whose answers are compared with the document
	maxVersionBases        = 12 // API paths whose older versions are tried
	maxUndocumentedPerPage = 20
)

// sensitiveField names a field an API's caller shouldn't get unasked: an
// account's rights or state, internal notes, credentials, and personal
// data. (Password hashes, salts, and secret keys are
// http.content.secret-field's.)
var sensitiveField = regexp.MustCompile(`(?i)^(is_?)?(admin|superuser|staff|root|internal|debug|deleted|hidden|private|verified|banned|locked)$|` +
	`role|permission|scope|internal|debug|^_|ssn|social_?security|birth|dob$|credit|card_?number|iban|account_?number|ip_?address|` +
	`last_?login|token|session|api_?key|password|reset|otp|mfa|2fa|secret|note|comment_?internal|stripe|customer_?id|tax`)

// versionSegment is a version in an API path: /v2/.
var versionSegment = regexp.MustCompile(`^v(\d{1,2})$`)

// APISpec compares what an API does with what its OpenAPI document says:
//
//   - each GET operation's answer (the scan's credentials, its examples)
//     against the documented success response: fields it doesn't document,
//     with names of rights, internal state, credentials, or personal data,
//     are http.api.undocumented-field: the API returns more of its records
//     than it means to, usually a whole database object serialized;
//   - API paths with a version (/api/v3/orders, from the document, the
//     app's own requests, and the crawl) asked for at each version below,
//     after a made-up one (v53) shows how the API answers a version it
//     doesn't have: an older one answered with data is http.api.old-version
//     (an API left running that the current one replaced, with its old
//     flaws), and one answered with data without credentials, where the
//     current one refuses, is http.api.old-version-unauthenticated.
//
// Only GET requests are sent.
type APISpec struct{}

func (APISpec) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.api-spec",
		Name: "API answers against its description, and older API versions",
		Description: "Compares GET operations' answers with their OpenAPI response schemas and reports undocumented fields " +
			"with sensitive names; and asks for API paths at older versions (/v1/ beside /v2/), reporting those still " +
			"answering, and those answering without credentials where the current version refuses.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"api", "disclosure"},
		Rules:         []string{ruleUndocumentedField, ruleOldVersion, ruleOldVersionNoAuth},
	}
}

func (APISpec) Run(ctx context.Context, env *engine.Env) error {
	undocumentedFields(ctx, env)
	olderVersions(ctx, env)
	return ctx.Err()
}

func undocumentedFields(ctx context.Context, env *engine.Env) {
	n := 0
	for _, op := range engine.Slice(env.KB, facts.APIOperations) {
		if ctx.Err() != nil || n >= maxSpecResponses {
			return
		}
		if op.Method != http.MethodGet || op.Response == nil || op.URL == nil || !facts.UnderTarget(env, op.URL) {
			continue
		}
		n++
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, op.URL.String(), nil)
		if err != nil {
			continue
		}
		req.Header.Set("Accept", "application/json")
		ex, err := env.HTTP.Do(req)
		if err != nil || ex.Response.StatusCode < 200 || ex.Response.StatusCode > 299 {
			continue
		}
		var v any
		if json.Unmarshal(ex.Body, &v) != nil {
			continue
		}
		all := op.Response.Undocumented(v, maxUndocumentedPerPage)
		var sensitive []string
		for _, p := range all {
			last := p[strings.LastIndexAny(p, ".]")+1:]
			if sensitiveField.MatchString(last) && !secretField.MatchString(last) {
				sensitive = append(sensitive, p)
			}
		}
		if len(sensitive) == 0 {
			continue
		}
		ev := ex.Evidence()
		ev.Highlight = sensitive[0][strings.LastIndexAny(sensitive[0], ".]")+1:]
		if ev.Response != nil {
			ev.Response.Body = maskSecretFields(ev.Response.Body)
		}
		ev.Data = map[string]string{"operation": op.ID, "fields": strings.Join(sensitive, ", "),
			"undocumented": strconv.Itoa(len(all)),
			"how": "the answer to " + op.ID + " has fields its OpenAPI response schema doesn't document, with names of " +
				"rights, internal state, credentials, or personal data: " + strings.Join(sensitive, ", ")}
		env.Emit(finding.Finding{RuleID: ruleUndocumentedField, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: op.URL.String(), Method: http.MethodGet}, Evidence: ev})
	}
}

// versioned is an API URL with a version segment.
type versioned struct {
	u     *url.URL
	index int // the segment's index in the path, split on "/"
	n     int // the version
}

// versionedURLs returns API URLs with a version segment (v2 and up), one per
// path (its version aside), at most maxVersionBases.
func versionedURLs(env *engine.Env) []versioned {
	var cands []*url.URL
	for _, op := range engine.Slice(env.KB, facts.APIOperations) {
		if op.Method == http.MethodGet && op.URL != nil {
			cands = append(cands, op.URL)
		}
	}
	for _, r := range engine.Slice(env.KB, facts.APIRequests) {
		if r.Method == http.MethodGet && r.Status >= 200 && r.Status < 300 {
			if u, err := url.Parse(r.URL); err == nil {
				cands = append(cands, u)
			}
		}
	}
	for _, ex := range facts.SortedPages(env.KB) {
		if ex.Response.StatusCode == http.StatusOK && strings.Contains(ex.Response.Header.Get("Content-Type"), "json") {
			cands = append(cands, ex.Request.URL)
		}
	}
	seen := map[string]bool{}
	var out []versioned
	for _, u := range cands {
		if len(out) >= maxVersionBases || !facts.UnderTarget(env, u) {
			continue
		}
		segs := strings.Split(u.Path, "/")
		for i, s := range segs {
			m := versionSegment.FindStringSubmatch(s)
			if m == nil {
				continue
			}
			n, _ := strconv.Atoi(m[1])
			key := strings.Join(segs[:i], "/") + "|" + s + "|" + strings.Join(segs[i+1:], "/")
			if n >= 2 && !seen[key] {
				seen[key] = true
				out = append(out, versioned{u: u, index: i, n: n})
			}
			break
		}
	}
	return out
}

// atVersion is v's URL with its version segment set to n.
func (v versioned) atVersion(n int) *url.URL {
	u := *v.u
	segs := strings.Split(u.Path, "/")
	segs[v.index] = "v" + strconv.Itoa(n)
	u.Path, u.RawPath = strings.Join(segs, "/"), ""
	return &u
}

func getJSON(ctx context.Context, env *engine.Env, u *url.URL) (*httpx.Exchange, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	return env.HTTP.Do(req)
}

// apiData reports an answer with data in it: 2xx, JSON, more than an empty
// document.
func apiData(ex *httpx.Exchange) bool {
	b := bytes.TrimSpace(ex.Body)
	return ex.Response.StatusCode >= 200 && ex.Response.StatusCode < 300 &&
		strings.Contains(ex.Response.Header.Get("Content-Type"), "json") && len(b) > 2 &&
		!slices.Contains([]string{"{}", "[]", "null"}, string(b))
}

func olderVersions(ctx context.Context, env *engine.Env) {
	reported := map[string]bool{} // the API's base and old version: one finding each
	for _, v := range versionedURLs(env) {
		if ctx.Err() != nil {
			return
		}
		// A version the API can't have: a router that answers any version
		// alike tells nothing.
		if ex, err := getJSON(ctx, env, v.atVersion(v.n+50)); err != nil || apiData(ex) {
			continue
		}
		current, err := getJSON(ctx, env, v.u)
		if err != nil {
			continue
		}
		var currentAnon *httpx.Exchange
		var old []string
		for n := v.n - 1; n >= 1; n-- {
			u := v.atVersion(n)
			ex, err := getJSON(ctx, env, u)
			if err != nil || !apiData(ex) {
				continue
			}
			old = append(old, "v"+strconv.Itoa(n))
			// Without credentials: does the old version answer where the
			// current one refuses?
			anon, err := getJSON(httpx.Anonymous(ctx), env, u)
			if err != nil || !apiData(anon) {
				continue
			}
			if currentAnon == nil {
				if currentAnon, err = getJSON(httpx.Anonymous(ctx), env, v.u); err != nil {
					continue
				}
			}
			if s := currentAnon.Response.StatusCode; s == http.StatusUnauthorized || s == http.StatusForbidden {
				ev := anon.Evidence()
				ev.Data = map[string]string{"current": v.u.String(), "current_without_credentials": strconv.Itoa(s),
					"how": "without credentials, " + v.u.Path + " refuses (" + strconv.Itoa(s) + "), and the older " + u.Path +
						" answers with data"}
				env.Emit(finding.Finding{RuleID: ruleOldVersionNoAuth, Confidence: finding.ConfidenceFirm,
					Location: finding.Location{URL: u.String(), Method: http.MethodGet}, Evidence: ev})
			}
		}
		base := strings.Join(strings.Split(v.u.Path, "/")[:v.index], "/")
		old = slices.DeleteFunc(old, func(o string) bool { return reported[base+"|"+o] })
		if len(old) == 0 {
			continue
		}
		for _, o := range old {
			reported[base+"|"+o] = true
		}
		ev := current.Evidence()
		ev.Data = map[string]string{"current": "v" + strconv.Itoa(v.n), "older": strings.Join(old, ", "),
			"how": v.u.Path + " is at v" + strconv.Itoa(v.n) + "; " + strings.Join(old, ", ") + " of the same path still " +
				map[bool]string{true: "answers", false: "answer"}[len(old) == 1] + " with data (a version that doesn't exist, v" + strconv.Itoa(v.n+50) + ", doesn't)"}
		env.Emit(finding.Finding{RuleID: ruleOldVersion, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: v.atVersion(v.n - 1).String(), Method: http.MethodGet}, Evidence: ev})
	}
}
