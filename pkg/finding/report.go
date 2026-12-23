package finding

import (
	"strings"
	"time"
)

// Tool identifies the scanner that produced a report.
type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// CheckStatus is the outcome of running one check.
type CheckStatus string

const (
	CheckOK      CheckStatus = "ok"
	CheckError   CheckStatus = "error"
	CheckSkipped CheckStatus = "skipped"
)

// ReasonOptIn is the CheckResult reason for an opt-in check that was not
// enabled (see the scan --enable flag).
const ReasonOptIn = "off by default; enable with --enable"

// CheckResult records what happened to a check during a scan.
type CheckResult struct {
	ID string `json:"id"`
	// Target is set when a report combines scans of several targets (yawast
	// mail: the domain, then each MX host as host:port), naming the one the
	// result is for. Added in schema 1.4.0.
	Target     string      `json:"target,omitempty"`
	Status     CheckStatus `json:"status"`
	Reason     string      `json:"reason,omitempty"` // error message or skip reason
	DurationMS int64       `json:"duration_ms,omitempty"`
	Findings   int         `json:"findings"`
	// Notes record limits that reduced what the check covered (for example,
	// the crawl stopping at its page budget), so a clean result is not taken
	// for full coverage.
	Notes []string `json:"notes,omitempty"`
}

// PanicPrefix begins the reason of a check that crashed (a panic the
// engine recovered), before the panic's value and stack trace.
const PanicPrefix = "panic: "

// Crashed reports whether the check failed by crashing: a bug in yawast,
// not a failure the scan's target or network caused.
func (c CheckResult) Crashed() bool {
	return c.Status == CheckError && strings.HasPrefix(c.Reason, PanicPrefix)
}

// Stats summarizes a scan.
type Stats struct {
	Requests int64          `json:"requests"`
	BySev    map[string]int `json:"findings_by_severity"`
	// OutOfScope counts requests not sent because the scan's URL scope
	// excluded them (--include-url, --exclude-url). Added in schema 1.5.0.
	OutOfScope int64 `json:"out_of_scope_requests,omitempty"`
	// Held counts requests not sent because they looked like they'd
	// change the site (a link that deletes, deactivates, or installs),
	// caught by the HTTP client's backstop after a check asked for them.
	Held int64 `json:"held_requests,omitempty"`
	// CreationBudgetSpent lists the endpoints (method and path) that made
	// as many records as a scan may: their other requests weren't sent.
	CreationBudgetSpent []string `json:"creation_budget_spent,omitempty"`
	// Failed counts requests that got no response (a connection error or
	// a timeout), after retries: results a check didn't get. Added in
	// schema 1.6.0.
	Failed int64 `json:"failed_requests,omitempty"`
	// OOB says what the out-of-band session did (--oob), when the scan had
	// one. Added in schema 1.6.0.
	OOB *OOBStats `json:"oob,omitempty"`
	// Throttled counts answers the target refused as too many requests
	// (429, or 503 with Retry-After): each was sent again after the scan
	// slowed down. ThrottledRate is the rate the scan slowed to, in
	// requests a second. Added in schema 1.6.0.
	Throttled     int64   `json:"throttled_requests,omitempty"`
	ThrottledRate float64 `json:"throttled_rate,omitempty"`
	// ThrottledRoutes are the routes that refused requests as too many,
	// each with its refusals ("paths with /export/ (12)"), the most
	// first: a route the target limits on its own is put off, not waited
	// on. Added in schema 1.8.0.
	ThrottledRoutes []string `json:"throttled_routes,omitempty"`
	// Idle is how long, in seconds, no check was at work, all of them
	// waiting for something but the target; IdleFor, that by what for (an
	// email, a one-time code). Added in schema 1.8.0.
	Idle    float64            `json:"idle_seconds,omitempty"`
	IdleFor map[string]float64 `json:"idle_for,omitempty"`
	// Suppressed counts findings an ignore rule matched; Unchanged, those
	// in the baseline report. Added in schema 1.5.0.
	Suppressed int `json:"suppressed,omitempty"`
	Unchanged  int `json:"unchanged,omitempty"`
}

// Report is the complete result of a scan.
type Report struct {
	SchemaVersion string `json:"schema_version"`
	Tool          Tool   `json:"tool"`
	Target        string `json:"target"`
	// Level is the scan's maximum intrusiveness (passive, safe, intrusive,
	// or dangerous). Added in schema 1.6.0.
	Level      string    `json:"level,omitempty"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	Findings   []Finding `json:"findings"`
	// Observations describe the target (technologies, methods, coverage)
	// without being problems; see ObservationKinds. Added in schema 1.3.0.
	Observations []Observation `json:"observations,omitempty"`
	Checks       []CheckResult `json:"checks"`
	Stats        Stats         `json:"stats"`
	// Rules contains catalog entries for every rule referenced in Findings,
	// so the report is self-describing.
	Rules []Rule `json:"rules"`
	// DataSources identifies external data the scan relied on (for example
	// current software versions), so results can be reproduced.
	DataSources []DataSource `json:"data_sources,omitempty"`
	// Compliance frames the findings by a compliance scheme's requirements,
	// when the scan was asked to (--compliance). Added in schema 1.7.0.
	Compliance *ComplianceReport `json:"compliance,omitempty"`
	// Incomplete is set, with the reason, when the scan stopped early
	// (interrupted, timed out, or a required check failed). Findings and
	// check results cover only what ran.
	Incomplete string `json:"incomplete,omitempty"`
}

// DataSource identifies a dataset used during a scan.
type DataSource struct {
	Name    string `json:"name"`
	Origin  string `json:"origin"`  // "embedded", a file path, or a URL
	Version string `json:"version"` // a content hash, after the data's date when it has one
}

// EventType names a streaming event.
type EventType string

const (
	EventScanStart   EventType = "scan.start"
	EventCheckStart  EventType = "check.start"
	EventCheckDone   EventType = "check.done"
	EventFinding     EventType = "finding"
	EventObservation EventType = "observation"
	EventScanDone    EventType = "scan.done"
)

// Event is a single entry in the streaming (JSONL) output.
type Event struct {
	Type        EventType    `json:"type"`
	Time        time.Time    `json:"time"`
	Target      string       `json:"target,omitempty"`
	Check       *CheckResult `json:"check,omitempty"`
	Finding     *Finding     `json:"finding,omitempty"`
	Observation *Observation `json:"observation,omitempty"`
	Stats       *Stats       `json:"stats,omitempty"`
}

// OOBStats is what a scan's out-of-band session did: the interactsh server,
// the payload hosts handed out, the interactions the server reported, and
// how many payloads had one.
type OOBStats struct {
	Server       string `json:"server"`
	Payloads     int    `json:"payloads"`
	Interactions int    `json:"interactions"`
	Matched      int    `json:"matched"`
	// Error is the last poll's error, if it failed: interactions may have
	// gone unseen.
	Error string `json:"error,omitempty"`
}
