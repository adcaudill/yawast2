package mcpserver

import (
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/rules"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// Limits on what a scan result carries inline; get_results pages through
// the rest.
const (
	inlineFindings     = 50
	inlineObservations = 40
	bodyLimit          = 8 << 10
)

// FindingOut is a finding without its HTTP evidence (see get_finding).
type FindingOut struct {
	Fingerprint string            `json:"fingerprint" jsonschema:"identifies the finding, for get_finding"`
	Rule        string            `json:"rule"`
	Title       string            `json:"title"`
	Severity    string            `json:"severity"`
	Confidence  string            `json:"confidence"`
	Check       string            `json:"check"`
	URL         string            `json:"url"`
	Method      string            `json:"method,omitempty"`
	Parameter   string            `json:"parameter,omitempty"`
	ParameterIn string            `json:"parameter_in,omitempty"`
	Payload     string            `json:"payload,omitempty"`
	Highlight   string            `json:"highlight,omitempty"`
	Data        map[string]string `json:"data,omitempty"`
}

// ObservationOut is a fact about the target that is not a problem.
type ObservationOut struct {
	Kind    string            `json:"kind"`
	Check   string            `json:"check"`
	Subject string            `json:"subject"`
	Value   string            `json:"value,omitempty"`
	Items   []string          `json:"items,omitempty"`
	Data    map[string]string `json:"data,omitempty"`
}

// CheckOut is a check that did not simply run cleanly: it failed, was
// skipped (with the reason), or noted limits on what it covered.
type CheckOut struct {
	ID       string   `json:"id"`
	Target   string   `json:"target,omitempty" jsonschema:"the host a combined scan's result is for (yawast mail: each MX host)"`
	Status   string   `json:"status"`
	Reason   string   `json:"reason,omitempty"`
	Notes    []string `json:"notes,omitempty"`
	Findings int      `json:"findings,omitempty"`
}

// ScanOut is a scan's state and, once it has finished, its results.
type ScanOut struct {
	ScanID      string `json:"scan_id"`
	Status      string `json:"status" jsonschema:"running, done, failed, or cancelled"`
	Mode        string `json:"mode"`
	Target      string `json:"target"`
	Level       string `json:"level"`
	ChecksDone  int    `json:"checks_done"`
	ChecksTotal int    `json:"checks_total"`
	Elapsed     string `json:"elapsed"`
	Error       string `json:"error,omitempty"`
	// Results, once finished.
	Incomplete          string           `json:"incomplete,omitempty"`
	Requests            int64            `json:"requests,omitempty"`
	FindingsBySeverity  map[string]int   `json:"findings_by_severity,omitempty"`
	Findings            []FindingOut     `json:"findings,omitempty"`
	FindingsOmitted     int              `json:"findings_omitted,omitempty"`
	Observations        []ObservationOut `json:"observations,omitempty"`
	ObservationsOmitted map[string]int   `json:"observations_omitted,omitempty" jsonschema:"observations not included, by kind; get_results returns them"`
	Checks              []CheckOut       `json:"checks,omitempty"`
	OptInSkipped        int              `json:"opt_in_skipped,omitempty" jsonschema:"opt-in checks that did not run (enable them by ID)"`
	Next                string           `json:"next,omitempty"`
}

func findingOut(f finding.Finding) FindingOut {
	return FindingOut{
		Fingerprint: f.Fingerprint, Rule: f.RuleID, Title: f.Title, Severity: f.Severity.String(),
		Confidence: f.Confidence.String(), Check: f.CheckID, URL: f.Location.URL, Method: f.Location.Method,
		Parameter: f.Location.Parameter, ParameterIn: f.Location.ParameterIn, Payload: f.Evidence.Payload,
		Highlight: clip(f.Evidence.Highlight, 500), Data: f.Evidence.Data,
	}
}

func observationOut(o finding.Observation) ObservationOut {
	return ObservationOut{Kind: o.Kind, Check: o.CheckID, Subject: o.Subject, Value: o.Value, Items: o.Items, Data: o.Data}
}

// sortFindings orders findings most severe first.
func sortFindings(fs []finding.Finding) []finding.Finding {
	out := slices.Clone(fs)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Severity > out[j].Severity })
	return out
}

// describe builds a scan's output.
func describe(r *run) ScanOut {
	status, done, total, _, rep, err := r.snapshot()
	out := ScanOut{
		ScanID: r.id, Status: status, Mode: string(r.mode), Target: r.target, Level: r.level,
		ChecksDone: done, ChecksTotal: total,
	}
	end := time.Now()
	r.mu.Lock()
	if !r.ended.IsZero() {
		end = r.ended
	}
	r.mu.Unlock()
	out.Elapsed = end.Sub(r.started).Round(time.Second).String()
	if err != nil {
		out.Error = err.Error()
	}
	if status == statusRunning {
		out.Next = "call get_scan with this scan_id (and wait_seconds) for the results"
		return out
	}
	if rep == nil {
		return out
	}
	out.Incomplete = rep.Incomplete
	out.Requests = rep.Stats.Requests
	out.FindingsBySeverity = rep.Stats.BySev
	fs := sortFindings(rep.Findings)
	for i, f := range fs {
		if i == inlineFindings {
			out.FindingsOmitted = len(fs) - i
			break
		}
		out.Findings = append(out.Findings, findingOut(f))
	}
	if len(rep.Observations) <= inlineObservations {
		for _, o := range rep.Observations {
			out.Observations = append(out.Observations, observationOut(o))
		}
	} else {
		out.ObservationsOmitted = map[string]int{}
		for _, o := range rep.Observations {
			out.ObservationsOmitted[o.Kind]++
		}
	}
	for _, c := range rep.Checks {
		switch {
		case c.Status == finding.CheckSkipped && c.Reason == finding.ReasonOptIn:
			out.OptInSkipped++
		case c.Status != finding.CheckOK || len(c.Notes) > 0:
			out.Checks = append(out.Checks, CheckOut{ID: c.ID, Target: c.Target, Status: string(c.Status), Reason: c.Reason, Notes: c.Notes, Findings: c.Findings})
		}
	}
	var next []string
	if out.FindingsOmitted > 0 || len(out.ObservationsOmitted) > 0 {
		next = append(next, "get_results pages through all findings and observations (filter by kind, rule, or severity)")
	}
	if len(out.Findings) > 0 {
		next = append(next, "get_finding returns a finding's HTTP evidence and the rule's description and remediation")
	}
	out.Next = strings.Join(next, "; ")
	return out
}

// FindingDetail is a finding with its evidence and its rule.
type FindingDetail struct {
	FindingOut
	Description string       `json:"description,omitempty"`
	Remediation string       `json:"remediation,omitempty"`
	CWE         []int        `json:"cwe,omitempty"`
	References  []string     `json:"references,omitempty"`
	Request     *HTTPMessage `json:"request,omitempty"`
	Response    *HTTPMessage `json:"response,omitempty"`
	Timestamp   string       `json:"timestamp,omitempty"`
}

// HTTPMessage is a request or response, with a long body cut short.
type HTTPMessage struct {
	Method    string              `json:"method,omitempty"`
	URL       string              `json:"url,omitempty"`
	Status    int                 `json:"status,omitempty"`
	Headers   map[string][]string `json:"headers,omitempty"`
	Body      string              `json:"body,omitempty"`
	Truncated bool                `json:"truncated,omitempty"`
}

func httpMessage(m *finding.HTTPMessage) *HTTPMessage {
	if m == nil {
		return nil
	}
	out := &HTTPMessage{Method: m.Method, URL: m.URL, Status: m.Status, Headers: m.Headers, Body: m.Body, Truncated: m.Truncated}
	if len(out.Body) > bodyLimit {
		out.Body, out.Truncated = out.Body[:bodyLimit], true
	}
	return out
}

func findingDetail(f finding.Finding, cat *rules.Catalog) FindingDetail {
	d := FindingDetail{
		FindingOut: findingOut(f), Request: httpMessage(f.Evidence.Request), Response: httpMessage(f.Evidence.Response),
		Timestamp: f.Timestamp.UTC().Format(time.RFC3339),
	}
	d.Highlight = f.Evidence.Highlight
	if cat != nil {
		if rule, ok := cat.Get(f.RuleID); ok {
			d.Description, d.Remediation, d.CWE = rule.Description, rule.Remediation, rule.CWE
			for _, ref := range rule.References {
				d.References = append(d.References, ref.URL)
			}
		}
	}
	return d
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
