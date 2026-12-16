package output

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/pkg/finding"
)

// maxMarkdownRows bounds the findings listed, so the summary fits GitHub's
// limits for step summaries and comments.
const maxMarkdownRows = 100

// markdownWriter renders a summary for a CI job page ($GITHUB_STEP_SUMMARY)
// or a pull request comment: counts, then a table of the new, unsuppressed
// findings, most severe first.
type markdownWriter struct{ w io.Writer }

func (*markdownWriter) OnEvent(finding.Event) {}

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", `\|`)
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

func (m *markdownWriter) Finish(r *finding.Report) error {
	var b strings.Builder
	fmt.Fprintf(&b, "## yawast: %s\n\n", mdCell(r.Target))
	var active []finding.Finding
	for _, f := range r.Findings {
		if f.Suppression == nil && f.BaselineState != finding.BaselineUnchanged {
			active = append(active, f)
		}
	}
	sort.SliceStable(active, func(i, j int) bool { return active[i].Severity > active[j].Severity })

	counts := map[finding.Severity]int{}
	for _, f := range active {
		counts[f.Severity]++
	}
	var parts []string
	for s := finding.SeverityCritical; s >= finding.SeverityInfo; s-- {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
		}
	}
	noun := "findings"
	if len(active) == 1 {
		noun = "finding"
	}
	line := fmt.Sprintf("**%d %s**", len(active), noun)
	if len(parts) > 0 {
		line += " (" + strings.Join(parts, ", ") + ")"
	}
	if r.Stats.Unchanged > 0 {
		line += fmt.Sprintf(", %d unchanged from the baseline", r.Stats.Unchanged)
	}
	if r.Stats.Suppressed > 0 {
		line += fmt.Sprintf(", %d suppressed", r.Stats.Suppressed)
	}
	fmt.Fprintf(&b, "%s · %d requests · %s\n\n", line, r.Stats.Requests, r.FinishedAt.Sub(r.StartedAt).Round(1e9))
	if r.Level == dangerousLevel {
		b.WriteString("> [!CAUTION]\n> " + dangerousNote + "\n\n")
	}
	if r.Incomplete != "" {
		fmt.Fprintf(&b, "> [!WARNING]\n> The scan is incomplete: %s\n\n", mdCell(r.Incomplete))
	}
	if len(active) > 0 {
		b.WriteString("| Severity | Finding | Location | Parameter |\n|---|---|---|---|\n")
		for i, f := range active {
			if i == maxMarkdownRows {
				fmt.Fprintf(&b, "\n…and %d more; see the full report.\n", len(active)-maxMarkdownRows)
				break
			}
			loc := f.Location.URL
			if f.Location.Method != "" && f.Location.Method != "GET" {
				loc = f.Location.Method + " " + loc
			}
			param := f.Location.Parameter
			if param == "" {
				param = f.Key
			}
			fmt.Fprintf(&b, "| %s | %s (`%s`) | %s | %s |\n", strings.ToUpper(f.Severity.String()), mdCell(f.Title),
				f.RuleID, mdCell(loc), mdCell(param))
		}
	}
	var failed []string
	for _, c := range r.Checks {
		switch {
		case c.Crashed():
			failed = append(failed, "`"+c.ID+"` (crashed: a bug in yawast)")
		case c.Status == finding.CheckError:
			failed = append(failed, "`"+c.ID+"`")
		}
	}
	if len(failed) > 0 {
		fmt.Fprintf(&b, "\nChecks that failed: %s\n", strings.Join(failed, ", "))
	}
	if c := r.Compliance; c != nil {
		fmt.Fprintf(&b, "\n### %s\n\n%s\n\n%s\n\n| Requirement | Status | Findings |\n|---|---|---|\n",
			mdCell(complianceTitle(c)), mdCell(complianceCounts(c)), mdCell(c.Notice))
		for _, req := range c.Requirements {
			found := ""
			if len(req.Rules) > 0 {
				found = fmt.Sprintf("%d: `%s`", len(req.Findings), strings.Join(req.Rules, "`, `"))
			}
			fmt.Fprintf(&b, "| %s %s | %s | %s |\n", mdCell(req.ID), mdCell(req.Title), complianceLabel(req.Status), found)
		}
	}
	_, err := io.WriteString(m.w, b.String())
	return err
}
