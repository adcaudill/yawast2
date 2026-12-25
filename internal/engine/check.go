// Package engine schedules and runs checks against a target, collects their
// findings, and streams events to output sinks.
package engine

import (
	"context"
	"fmt"
	"strings"
)

// Intrusiveness describes the worst-case impact a check (or a single probe)
// may have on the target. Users cap it per scan; the engine refuses to run
// anything above the cap.
type Intrusiveness int

const (
	// Passive: only requests an ordinary browser visit would make.
	Passive Intrusiveness = iota
	// Safe: unusual but harmless requests (file probes, error-inducing input
	// sent to idempotent endpoints). Should not change server state.
	Safe
	// Intrusive: may change state or create load (submitting POST forms,
	// time-based payloads, brute force).
	Intrusive
	// Dangerous: may have side effects beyond the request itself, even with
	// a harmless payload: confirming the flaw means triggering it, which can
	// crash a worker process or leave the service unstable. Only for test
	// and lab systems; never part of a default scan, and not available to
	// agents (yawast mcp).
	Dangerous
)

var intrusivenessNames = [...]string{"passive", "safe", "intrusive", "dangerous"}

func (i Intrusiveness) String() string {
	if i < 0 || int(i) >= len(intrusivenessNames) {
		return fmt.Sprintf("intrusiveness(%d)", int(i))
	}
	return intrusivenessNames[i]
}

func (i Intrusiveness) MarshalText() ([]byte, error) { return []byte(i.String()), nil }

// ParseIntrusiveness parses a level name.
func ParseIntrusiveness(s string) (Intrusiveness, error) {
	for i, n := range intrusivenessNames {
		if strings.EqualFold(s, n) {
			return Intrusiveness(i), nil
		}
	}
	return 0, fmt.Errorf("unknown intrusiveness %q (want passive, safe, intrusive, or dangerous)", s)
}

// Phase orders check execution. All checks in a phase finish before the next
// phase starts, so later phases can rely on facts published earlier. The
// exception is PhaseFinal's checks that work on accounts of their own
// (Apart), which start after PhaseAnalysis.
type Phase int

const (
	// PhaseRecon fetches the target and establishes baselines and fingerprints.
	PhaseRecon Phase = iota
	// PhaseDiscovery finds content and injection points (crawling, forms).
	PhaseDiscovery
	// PhaseAnalysis evaluates what has been collected (headers, cookies, ...).
	PhaseAnalysis
	// PhaseStore stores values and watches the site's other pages for what
	// they do there (second-order SQL injection), before PhaseActive's
	// payloads, which forms store too, change those pages.
	PhaseStore
	// PhaseActive sends attack payloads to discovered injection points:
	// those that only read first, then those that write (EachPoint).
	PhaseActive
	// PhaseWrite stores content the site shows its visitors (stored XSS's
	// markup, uploaded files), after PhaseActive's comparisons: content
	// stored while another check compares a page that lists it (a new
	// book in a sidebar) changes the page under the comparison.
	PhaseWrite
	// PhaseLoad sends probes meant to slow the server (regular expression
	// denial of service), after every other active check: on a server that
	// handles one request at a time, a slow response would delay the other
	// checks' requests and disturb their timing, and their requests would
	// disturb these probes' timing.
	PhaseLoad
	// PhaseFinal analyzes responses gathered during the whole scan,
	// including those to active probes. It sends no requests.
	PhaseFinal
)

var phaseNames = [...]string{"recon", "discovery", "analysis", "store", "active", "write", "load", "final"}

func (p Phase) String() string {
	if p < 0 || int(p) >= len(phaseNames) {
		return fmt.Sprintf("phase(%d)", int(p))
	}
	return phaseNames[p]
}

func (p Phase) MarshalText() ([]byte, error) { return []byte(p.String()), nil }

// Meta describes a check. IDs are stable, dotted identifiers.
type Meta struct {
	ID            string        `json:"id"`
	Name          string        `json:"name"`
	Description   string        `json:"description"`
	Phase         Phase         `json:"phase"`
	Intrusiveness Intrusiveness `json:"intrusiveness"`
	Tags          []string      `json:"tags,omitempty"`
	// Rules lists every rule ID the check may emit. Emitting an unlisted rule
	// is a bug and is reported as a check error.
	Rules []string `json:"rules,omitempty"`
	// Observes lists the observation kinds (finding.ObservationKinds) the
	// check may record; recording another kind is a check error.
	Observes []string `json:"observes,omitempty"`
	// Required marks a check whose failure makes the rest of the scan
	// meaningless (e.g. the target cannot be reached). Its failure stops the
	// scan after the current phase and is returned from Run as an error.
	Required bool `json:"required,omitempty"`
	// Requires lists technologies the check needs (all of them, each any of
	// its names). When the identified stack rules one out, the check does not
	// run, and the report says why ("not applicable"). Unknown never rules
	// anything out (see internal/stack).
	Requires []Requirement `json:"requires,omitempty"`
	// Affects lists the product versions a check can find something in (a
	// CVE's affected releases): any of them. When the version of every
	// product listed is reliably known and outside its ranges, the check
	// does not run, and the report says why ("not applicable"). An unknown
	// version never rules anything out (see internal/stack).
	Affects []Affected `json:"affects,omitempty"`
	// OptIn marks a check that is off by default because of its cost (for
	// example, it multiplies the number of requests). It runs only when named
	// in Selection.Enable, or by its exact ID in Selection.Include.
	OptIn bool `json:"opt_in,omitempty"`
	// After lists checks of the same phase this one waits for (it reads
	// what they find): discovery.render's routes and API requests, for
	// the analysis checks that make injection points of them. Checks of
	// other phases, or not in the scan, are ignored.
	After []string `json:"after,omitempty"`
	// Leads marks a check the rest of its phase waits for: it adds what
	// they read (discovery.render's pages, forms, and requests).
	Leads bool `json:"leads,omitempty"`
	// Priority starts a check before the others of its phase that can start
	// too: higher first, then by ID. A scan with a time limit may end before
	// the last ones have run, so those whose findings matter most go first.
	Priority int `json:"-"`
	// Writes marks a check that changes what the site holds other than
	// through facts.EachPoint (which sees to it by itself): at intrusive,
	// it runs while no other check of its phase compares pages, or writes
	// (Env.BeginWrites).
	Writes bool `json:"writes,omitempty"`
	// Escalates says what the check adds above its own level, at each
	// level that allows more (an injection check's forms and time delays
	// at intrusive), so a user choosing --level knows what each brings.
	Escalates []Escalation `json:"escalates,omitempty"`
}

// Escalation is what a check adds at a level above its own.
type Escalation struct {
	Level Intrusiveness `json:"level"`
	Adds  string        `json:"adds"`
}

// FormsEscalation is what an injection check adds at the intrusive level:
// the points that send data (see Env.AllowsPoint).
var FormsEscalation = Escalation{Level: Intrusive,
	Adds: "Tests forms and other requests that send data (POST, PUT, and JSON, XML, and multipart bodies), not only URLs' query parameters."}

// Check is a unit of scanning work.
//
// Run must honor ctx cancellation, must not print, and reports results only
// through env.Emit. Returning an error marks the check as failed without
// aborting the scan.
type Check interface {
	Meta() Meta
	Run(ctx context.Context, env *Env) error
}

// Requirement is a technology a check needs: any of Names in Dimension
// (os, server, language, framework; see internal/stack). By default the
// check runs unless the stack rules the technology out; with Evidence, it
// runs only when something the scan collected shows it, for checks that
// spend many requests (or could disrupt a server) testing for one product.
type Requirement struct {
	Dimension string   `json:"dimension"`
	Names     []string `json:"names"`
	Evidence  bool     `json:"evidence,omitempty"`
}

// Affected is a product, by its software key (apache_httpd, apache_tomcat,
// php, wordpress, ...; see internal/software), and the versions a check can
// find something in. Each range is "low - high" (inclusive), "<=high",
// "<high", or one version or line ("8.0"); a version with fewer components
// covers its whole line ("10.0" is every 10.0.x), and suffixes such as
// milestones ("9.0.0.M1", "10.1.0-M1") count as the release they precede.
type Affected struct {
	Product  string   `json:"product"`
	Versions []string `json:"versions"`
}

// versionApplicability decides whether the known versions rule a check's
// Affects out; set by internal/stack (SetVersionApplicability).
var versionApplicability func(env *Env, a []Affected) (bool, string)

// SetVersionApplicability installs the function that decides whether a
// check's affected versions are ruled out.
func SetVersionApplicability(f func(env *Env, a []Affected) (bool, string)) { versionApplicability = f }

// applicability decides whether the stack rules a requirement out; set by
// internal/stack (SetApplicability), which the engine cannot import.
var applicability func(env *Env, r Requirement) (bool, string)

// SetApplicability installs the function that decides whether a check's
// requirements are ruled out.
func SetApplicability(f func(env *Env, r Requirement) (bool, string)) { applicability = f }
