package output

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"os"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/pkg/finding"
)

type textWriter struct {
	w     io.Writer
	color bool
}

// ANSI styles for terminals. Severity colors use the 256-color palette,
// which every current terminal supports.
var severityStyle = map[finding.Severity]string{
	finding.SeverityCritical: "1;38;5;196",
	finding.SeverityHigh:     "1;38;5;208",
	finding.SeverityMedium:   "1;38;5;220",
	finding.SeverityLow:      "1;38;5;75",
	finding.SeverityInfo:     "1;38;5;245",
}

const (
	styleBold = "1"
	styleDim  = "2"
)

// paint wraps s in an ANSI style when writing to a terminal.
func (t *textWriter) paint(style, s string) string {
	if !t.color || s == "" {
		return s
	}
	return "\x1b[" + style + "m" + s + "\x1b[0m"
}

// useColor reports whether w is a terminal that should get colors: not when
// output is piped or written to a file, or NO_COLOR (no-color.org) is set,
// or TERM is dumb. Windows consoles get colors in Windows Terminal, which
// interprets ANSI sequences.
func useColor(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	if runtime.GOOS == "windows" && os.Getenv("WT_SESSION") == "" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func (*textWriter) OnEvent(finding.Event) {}

func (t *textWriter) Finish(r *finding.Report) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s - %s\n\n", t.paint(styleBold, r.Tool.Name), r.Tool.Version, r.Target)

	// Suppressed findings, and those unchanged from the baseline, are
	// counted in the summary rather than listed.
	var shown []finding.Finding
	for _, f := range r.Findings {
		if f.Suppression == nil && f.BaselineState != finding.BaselineUnchanged {
			shown = append(shown, f)
		}
	}
	if len(shown) == 0 {
		if len(r.Findings) == 0 {
			b.WriteString("No findings.\n")
		} else {
			b.WriteString("No new findings.\n")
		}
	}
	for _, f := range shown {
		fmt.Fprintf(&b, "%s %s %s\n", t.paint(severityStyle[f.Severity], "["+strings.ToUpper(f.Severity.String())+"]"),
			t.paint(styleBold, f.Title), t.paint(styleDim, "("+f.RuleID+")"))
		loc := f.Location.URL
		if f.Location.Method != "" {
			loc = f.Location.Method + " " + loc
		}
		fmt.Fprintf(&b, "    %s%s\n", t.paint(styleDim, "at:        "), loc)
		if f.Location.Parameter != "" {
			fmt.Fprintf(&b, "    %s%s (%s)\n", t.paint(styleDim, "parameter: "), f.Location.Parameter, f.Location.ParameterIn)
		}
		if f.Key != "" {
			fmt.Fprintf(&b, "    %s%s\n", t.paint(styleDim, "item:      "), f.Key)
		}
		if f.Evidence.Payload != "" {
			fmt.Fprintf(&b, "    %s%q\n", t.paint(styleDim, "payload:   "), f.Evidence.Payload)
		}
		if f.Evidence.Highlight != "" {
			fmt.Fprintf(&b, "    %s%s\n", t.paint(styleDim, "evidence:  "), f.Evidence.Highlight)
		}
		for i, l := range f.Evidence.Diff {
			label := "           "
			if i == 0 {
				label = "differs:   "
			}
			fmt.Fprintf(&b, "    %s%s\n", t.paint(styleDim, label), l)
		}
		if len(f.Evidence.Data) > 0 {
			keys := make([]string, 0, len(f.Evidence.Data))
			for k := range f.Evidence.Data {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			parts := make([]string, len(keys))
			for i, k := range keys {
				parts[i] = k + "=" + f.Evidence.Data[k]
			}
			fmt.Fprintf(&b, "    %s%s\n", t.paint(styleDim, "details:   "), strings.Join(parts, "; "))
		}
		b.WriteByte('\n')
	}

	t.writeObservations(&b, r.Observations)
	t.writeCompliance(&b, r.Compliance)

	var errored, skipped, optIn []finding.CheckResult
	for _, c := range r.Checks {
		switch {
		case c.Status == finding.CheckError:
			errored = append(errored, c)
		case c.Status == finding.CheckSkipped && c.Reason == finding.ReasonOptIn:
			optIn = append(optIn, c)
		case c.Status == finding.CheckSkipped:
			skipped = append(skipped, c)
		}
	}
	if r.Level == dangerousLevel {
		fmt.Fprintf(&b, "DANGEROUS: %s\n", dangerousNote)
	}
	if r.Incomplete != "" {
		fmt.Fprintf(&b, "INCOMPLETE: %s\n", r.Incomplete)
	}
	for _, c := range r.Checks {
		for _, n := range c.Notes {
			fmt.Fprintf(&b, "note (%s): %s\n", checkName(c), n)
		}
	}
	for _, c := range errored {
		if c.Crashed() {
			fmt.Fprintf(&b, "check %s crashed: %s\n  This is a bug in yawast; please report it at %s, with the stack trace "+
				"(in the JSON report, --format json).\n", checkName(c), firstLine(c.Reason), issuesURL)
			continue
		}
		fmt.Fprintf(&b, "check %s failed: %s\n", checkName(c), firstLine(c.Reason))
	}
	if len(skipped) > 0 {
		ids := make([]string, len(skipped))
		for i, c := range skipped {
			ids[i] = checkName(c)
		}
		fmt.Fprintf(&b, "skipped (raise --level to run): %s\n", strings.Join(ids, ", "))
	}
	if len(optIn) > 0 {
		ids := make([]string, len(optIn))
		for i, c := range optIn {
			ids[i] = checkName(c)
		}
		fmt.Fprintf(&b, "off by default (run with --enable): %s\n", strings.Join(ids, ", "))
	}

	noun := "findings"
	if len(shown) == 1 {
		noun = "finding"
	}
	summary := fmt.Sprintf("%d %s", len(shown), noun)
	if slices.ContainsFunc(r.Findings, func(f finding.Finding) bool { return f.BaselineState != "" }) {
		summary = fmt.Sprintf("%d new %s, %d unchanged from the baseline", len(shown), noun, r.Stats.Unchanged)
	}
	if r.Stats.Suppressed > 0 {
		summary += fmt.Sprintf(", %d suppressed", r.Stats.Suppressed)
	}
	if r.Stats.OutOfScope > 0 {
		summary += fmt.Sprintf(", %d requests out of scope", r.Stats.OutOfScope)
	}
	if r.Stats.Failed > 0 {
		summary += fmt.Sprintf(", %d requests failed (no response, after retries)", r.Stats.Failed)
	}
	if r.Stats.Throttled > 0 {
		summary += fmt.Sprintf(", %d refused as too many", r.Stats.Throttled)
		if len(r.Stats.ThrottledRoutes) > 0 {
			summary += " (most by " + r.Stats.ThrottledRoutes[0] + ")"
		}
	}
	took := r.FinishedAt.Sub(r.StartedAt).Round(1e6).String()
	// Idle for a tenth of the scan or more, by what for, the most first.
	if total := r.FinishedAt.Sub(r.StartedAt).Seconds(); r.Stats.Idle >= 10 && r.Stats.Idle >= total/10 && len(r.Stats.IdleFor) > 0 {
		why := slices.SortedFunc(maps.Keys(r.Stats.IdleFor), func(a, b string) int {
			return cmp.Or(cmp.Compare(r.Stats.IdleFor[b], r.Stats.IdleFor[a]), cmp.Compare(a, b))
		})
		took += fmt.Sprintf(" (%.0fs of it waiting, the most for %s)", r.Stats.Idle, why[0])
	}
	b.WriteString("\n" + t.paint(styleBold, fmt.Sprintf("%s, %d requests, %s",
		summary, r.Stats.Requests, took)) + "\n")
	_, err := io.WriteString(t.w, b.String())
	return err
}

// issuesURL is where a crash is reported.
const issuesURL = "https://github.com/adcaudill/yawast2/issues"

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// writeObservations prints one line per observation; long lists are
// summarized (the JSON output has them in full).
func (t *textWriter) writeObservations(b *strings.Builder, obs []finding.Observation) {
	if len(obs) == 0 {
		return
	}
	b.WriteString(t.paint(styleBold, "Observations:") + "\n")
	for _, o := range obs {
		var line string
		switch o.Kind {
		case "technology":
			line = strings.TrimSpace(o.Subject + " " + o.Value)
			var tags []string
			for _, k := range []string{"category", "status"} {
				if v := o.Data[k]; v != "" {
					tags = append(tags, v)
				}
			}
			if len(tags) > 0 {
				line += " [" + strings.Join(tags, "; ") + "]"
			}
		case "crawl":
			line = fmt.Sprintf("%s pages, %s forms, %s injection points", o.Data["pages"], o.Data["forms"], o.Data["injection_points"])
			if o.Data["stopped_at_limit"] == "true" {
				line += " (stopped at --max-pages " + o.Data["max_pages"] + ")"
			}
		case "injection.points":
			line = fmt.Sprintf("%d listed in the JSON output", len(o.Items))
		case "third-party.scripts":
			line = fmt.Sprintf("%d from %s", len(o.Items), o.Data["origins"])
		case "robots.txt":
			line = fmt.Sprintf("%s: %d rule paths", o.Subject, len(o.Items))
		case "dns.address":
			line = o.Subject + " -> " + o.Value
			var tags []string
			for _, k := range []string{"ptr", "asn", "as_name"} {
				if v := o.Data[k]; v != "" {
					tags = append(tags, v)
				}
			}
			if len(tags) > 0 {
				line += " (" + strings.Join(tags, "; ") + ")"
			}
		case "dns.record":
			line = o.Subject + " " + o.Value + ": " + strings.Join(o.Items, "; ")
		case "dns.subdomain":
			line = o.Subject + ": " + strings.Join(o.Items, ", ")
		case "sitemap":
			line = fmt.Sprintf("%s (%s, %s page URLs)", o.Subject, o.Data["format"], o.Data["page_urls"])
		default:
			parts := []string{o.Subject}
			if o.Value != "" {
				parts = append(parts, o.Value)
			}
			if len(o.Items) > 0 {
				parts = append(parts, strings.Join(o.Items, ", "))
			}
			line = strings.Join(parts, ": ")
		}
		fmt.Fprintf(b, "  %s %s\n", t.paint(styleDim, fmt.Sprintf("%-20s", o.Kind)), line)
	}
	b.WriteByte('\n')
}

// checkName is a check's ID, with the target it ran against in combined
// scans.
func checkName(c finding.CheckResult) string {
	if c.Target != "" {
		return c.ID + " @ " + c.Target
	}
	return c.ID
}

// writeCompliance prints the report framed by a compliance scheme: each
// requirement with its status, findings, and note.
func (t *textWriter) writeCompliance(b *strings.Builder, c *finding.ComplianceReport) {
	if c == nil {
		return
	}
	b.WriteString(t.paint(styleBold, complianceTitle(c)+":") + " " + complianceCounts(c) + "\n")
	b.WriteString(t.paint(styleDim, "  "+c.Notice) + "\n")
	for _, r := range c.Requirements {
		label := complianceLabel(r.Status)
		if r.Status == finding.CompliancePotentialViolation {
			label = t.paint(styleBold, label) + fmt.Sprintf(" (%d: %s)", len(r.Findings), strings.Join(r.Rules, ", "))
		}
		fmt.Fprintf(b, "  %-7s %s: %s\n", r.ID, r.Title, label)
	}
	b.WriteByte('\n')
}
