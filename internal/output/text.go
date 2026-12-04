package output

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/pkg/finding"
)

type textWriter struct{ w io.Writer }

func (*textWriter) OnEvent(finding.Event) {}

func (t *textWriter) Finish(r *finding.Report) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s - %s\n\n", r.Tool.Name, r.Tool.Version, r.Target)

	if len(r.Findings) == 0 {
		b.WriteString("No findings.\n")
	}
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "[%s] %s (%s)\n", strings.ToUpper(f.Severity.String()), f.Title, f.RuleID)
		loc := f.Location.URL
		if f.Location.Method != "" {
			loc = f.Location.Method + " " + loc
		}
		fmt.Fprintf(&b, "    at:        %s\n", loc)
		if f.Location.Parameter != "" {
			fmt.Fprintf(&b, "    parameter: %s (%s)\n", f.Location.Parameter, f.Location.ParameterIn)
		}
		if f.Key != "" {
			fmt.Fprintf(&b, "    item:      %s\n", f.Key)
		}
		if f.Evidence.Payload != "" {
			fmt.Fprintf(&b, "    payload:   %q\n", f.Evidence.Payload)
		}
		if f.Evidence.Highlight != "" {
			fmt.Fprintf(&b, "    evidence:  %s\n", f.Evidence.Highlight)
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
			fmt.Fprintf(&b, "    details:   %s\n", strings.Join(parts, "; "))
		}
		b.WriteByte('\n')
	}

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
	if r.Incomplete != "" {
		fmt.Fprintf(&b, "INCOMPLETE: %s\n", r.Incomplete)
	}
	for _, c := range r.Checks {
		for _, n := range c.Notes {
			fmt.Fprintf(&b, "note (%s): %s\n", c.ID, n)
		}
	}
	for _, c := range errored {
		fmt.Fprintf(&b, "check %s failed: %s\n", c.ID, firstLine(c.Reason))
	}
	if len(skipped) > 0 {
		ids := make([]string, len(skipped))
		for i, c := range skipped {
			ids[i] = c.ID
		}
		fmt.Fprintf(&b, "skipped (raise --level to run): %s\n", strings.Join(ids, ", "))
	}
	if len(optIn) > 0 {
		ids := make([]string, len(optIn))
		for i, c := range optIn {
			ids[i] = c.ID
		}
		fmt.Fprintf(&b, "off by default (run with --enable): %s\n", strings.Join(ids, ", "))
	}

	fmt.Fprintf(&b, "\n%d findings, %d requests, %s\n",
		len(r.Findings), r.Stats.Requests, r.FinishedAt.Sub(r.StartedAt).Round(1e6))
	_, err := io.WriteString(t.w, b.String())
	return err
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
