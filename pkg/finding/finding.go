// Package finding defines the public result schema produced by yawast scans.
//
// Types in this package are part of the stable, versioned output contract:
// JSON field names and rule IDs must not change once released, as CI baselines
// and downstream tooling depend on them.
package finding

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// SchemaVersion is the version of the JSON report schema. Bump the major
// component on any breaking change to field names or semantics.
const SchemaVersion = "1.8.0"

// Severity ranks the impact of a finding.
type Severity int

const (
	SeverityInfo Severity = iota
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

var severityNames = [...]string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < 0 || int(s) >= len(severityNames) {
		return fmt.Sprintf("severity(%d)", int(s))
	}
	return severityNames[s]
}

// ParseSeverity converts a severity name (case-insensitive) to a Severity.
func ParseSeverity(v string) (Severity, error) {
	for i, n := range severityNames {
		if strings.EqualFold(v, n) {
			return Severity(i), nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q (want one of %s)", v, strings.Join(severityNames[:], ", "))
}

func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

func (s *Severity) UnmarshalText(b []byte) error {
	v, err := ParseSeverity(string(b))
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// Confidence expresses how certain a check is that a finding is real.
type Confidence int

const (
	ConfidenceTentative Confidence = iota
	ConfidenceFirm
	ConfidenceCertain
)

var confidenceNames = [...]string{"tentative", "firm", "certain"}

func (c Confidence) String() string {
	if c < 0 || int(c) >= len(confidenceNames) {
		return fmt.Sprintf("confidence(%d)", int(c))
	}
	return confidenceNames[c]
}

func (c Confidence) MarshalText() ([]byte, error) { return []byte(c.String()), nil }

func (c *Confidence) UnmarshalText(b []byte) error {
	for i, n := range confidenceNames {
		if strings.EqualFold(string(b), n) {
			*c = Confidence(i)
			return nil
		}
	}
	return fmt.Errorf("unknown confidence %q", string(b))
}

// Reference is an external link describing a rule.
type Reference struct {
	Title string `json:"title" yaml:"title"`
	URL   string `json:"url" yaml:"url"`
}

// Rule is the catalog entry describing a class of finding. Rule IDs are
// stable, dotted identifiers such as "http.headers.hsts.missing".
type Rule struct {
	ID          string      `json:"id" yaml:"id"`
	Name        string      `json:"name" yaml:"name"`
	Severity    Severity    `json:"severity" yaml:"severity"`
	Description string      `json:"description" yaml:"description"`
	Remediation string      `json:"remediation,omitempty" yaml:"remediation"`
	CWE         []int       `json:"cwe,omitempty" yaml:"cwe"`
	Tags        []string    `json:"tags,omitempty" yaml:"tags"`
	References  []Reference `json:"references,omitempty" yaml:"references"`
	// Impact says what an attacker can do with the finding, and Details
	// (Markdown) explains it further, with examples of fixes. Both are
	// optional. Added in schema 1.6.0.
	Impact  string `json:"impact,omitempty" yaml:"impact"`
	Details string `json:"details,omitempty" yaml:"details"`
	// Compliance maps a compliance scheme ("pci-dss") to the requirements
	// whose potential violation the rule's findings show. It comes from
	// the catalog's scheme files, not the rule's own entry. Added in
	// schema 1.7.0.
	Compliance map[string][]string `json:"compliance,omitempty" yaml:"-"`
}

// Location identifies where a finding was observed.
type Location struct {
	URL       string `json:"url"`
	Method    string `json:"method,omitempty"`
	Parameter string `json:"parameter,omitempty"`
	// ParameterIn is the injection point location (query, body, header, ...).
	ParameterIn string `json:"parameter_in,omitempty"`
}

// HTTPMessage is a captured, possibly truncated, HTTP request or response.
type HTTPMessage struct {
	Method    string              `json:"method,omitempty"`
	URL       string              `json:"url,omitempty"`
	Status    int                 `json:"status,omitempty"`
	Headers   map[string][]string `json:"headers,omitempty"`
	Body      string              `json:"body,omitempty"`
	Truncated bool                `json:"truncated,omitempty"`
}

// Evidence supports a finding. Highlight is the specific fragment (header
// value, error string, reflected payload) that triggered the finding.
type Evidence struct {
	Request  *HTTPMessage `json:"request,omitempty"`
	Response *HTTPMessage `json:"response,omitempty"`
	// Label names the exchange in Request and Response when it is one of
	// several, such as "False condition". Added in schema 1.6.0.
	Label     string            `json:"label,omitempty"`
	Payload   string            `json:"payload,omitempty"`
	Highlight string            `json:"highlight,omitempty"`
	Data      map[string]string `json:"data,omitempty"`
	// Related are more exchanges that support the finding, such as the
	// original request and the opposite condition of a boolean-based test.
	// Added in schema 1.6.0.
	Related []Exchange `json:"related,omitempty"`
	// Diff lists, for a finding that compared answers (a condition's true
	// and false, a value stored with quotes and with them doubled), the
	// lines that differed: "- " in the first, "+ " in this response. The
	// bodies above are cut short; these come from the whole answers.
	// Added in schema 1.8.0.
	Diff []string `json:"diff,omitempty"`
}

// Exchange is a labeled request and response, with the fragment of the
// response that matters, if any.
type Exchange struct {
	Label     string       `json:"label"`
	Request   *HTTPMessage `json:"request,omitempty"`
	Response  *HTTPMessage `json:"response,omitempty"`
	Highlight string       `json:"highlight,omitempty"`
}

// Finding is a single result emitted by a check.
type Finding struct {
	RuleID     string     `json:"rule_id"`
	Title      string     `json:"title"`
	Severity   Severity   `json:"severity"`
	Confidence Confidence `json:"confidence"`
	CheckID    string     `json:"check_id"`
	Location   Location   `json:"location"`
	Evidence   Evidence   `json:"evidence"`
	// Key distinguishes findings of the same rule at the same location (for
	// example, a cookie name). It feeds the fingerprint and should be stable
	// across runs: never include timestamps, nonces, or random values.
	Key         string    `json:"key,omitempty"`
	Fingerprint string    `json:"fingerprint"`
	Timestamp   time.Time `json:"timestamp"`
	// BaselineState is set when the scan compared against a baseline
	// report (--baseline): new, or unchanged (in the baseline). Added in
	// schema 1.5.0.
	BaselineState string `json:"baseline_state,omitempty"`
	// Suppression is set when an ignore rule matched the finding. Added in
	// schema 1.5.0.
	Suppression *Suppression `json:"suppression,omitempty"`
}

// Baseline states.
const (
	BaselineNew       = "new"
	BaselineUnchanged = "unchanged"
)

// Suppression says why a finding is ignored.
type Suppression struct {
	Reason string `json:"reason"`
	// Match is the ignore rule that matched, such as "rule http.headers.*,
	// url /legacy/".
	Match   string `json:"match"`
	Expires string `json:"expires,omitempty"`
}

// ComputeFingerprint returns a stable identifier used for de-duplication,
// baselines, and suppressions. It intentionally excludes evidence bodies,
// which vary from run to run.
func (f *Finding) ComputeFingerprint() string {
	h := sha256.New()
	for _, part := range []string{
		f.RuleID,
		normalizeURL(f.Location.URL),
		strings.ToUpper(f.Location.Method),
		f.Location.ParameterIn,
		f.Location.Parameter,
		f.Key,
	} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

func normalizeURL(u string) string {
	// Query strings carry run-specific values (including payloads); the
	// parameter name is captured separately in Location.
	p, err := url.Parse(u)
	if err != nil {
		return u
	}
	p.Scheme = strings.ToLower(p.Scheme)
	p.Host = strings.ToLower(p.Host)
	p.RawQuery, p.Fragment, p.RawFragment = "", "", ""
	return p.String()
}
