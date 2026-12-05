// Command rulepages writes a page for each rule to the site
// (docs/rules/<rule-id>.md), from the rule catalog and the checks that
// report each rule; scripts/update-site-data.sh runs it.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	_ "github.com/adcaudill/yawast2/checks/all"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/rules"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const dir = "docs/rules"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	cat, err := rules.Default()
	if err != nil {
		return err
	}
	byRule := map[string][]engine.Meta{}
	for _, c := range engine.Registered() {
		m := c.Meta()
		for _, r := range m.Rules {
			byRule[r] = append(byRule[r], m)
		}
	}
	old, _ := filepath.Glob(filepath.Join(dir, "*.md"))
	for _, p := range old {
		if err := os.Remove(p); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // a public site directory
		return err
	}
	for _, r := range cat.All() {
		if err := os.WriteFile(filepath.Join(dir, r.ID+".md"), []byte(page(r, byRule[r.ID], cat)), 0o644); err != nil { //nolint:gosec // a public page
			return err
		}
	}
	return nil
}

// quote renders a YAML string (JSON strings are valid YAML).
func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// text makes catalog prose (plain text, not Markdown) safe in a Markdown
// page: angle brackets ("<object>", "<domain>") would be read as HTML.
func text(s string) string {
	return strings.NewReplacer("<", "&lt;", ">", "&gt;").Replace(s)
}

// firstSentence is the page's meta description.
func firstSentence(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if i := strings.Index(s, ". "); i > 0 {
		return s[:i+1]
	}
	return s
}

var levelNames = map[engine.Intrusiveness]string{engine.Passive: "passive", engine.Safe: "safe", engine.Intrusive: "intrusive"}

func page(r finding.Rule, checks []engine.Meta, cat *rules.Catalog) string {
	var b strings.Builder
	fmt.Fprintf(&b, "---\nlayout: doc\ntitle: %s\npermalink: /rules/%s/\nsection: reference\nrule: %s\ndescription: %s\n---\n",
		quote(r.Name), r.ID, r.ID, quote(firstSentence(r.Description)))
	b.WriteString("<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->\n")
	// The text quotes template syntax ({{ name }}) that Liquid must not run.
	b.WriteString("{% raw %}\n")
	fmt.Fprintf(&b, "<p class=\"rule-meta\"><code>%s</code> <span class=\"badge sev-%s\">%s</span>", r.ID, r.Severity, r.Severity)
	for _, c := range r.CWE {
		fmt.Fprintf(&b, ` <a class="badge" href="https://cwe.mitre.org/data/definitions/%d.html">CWE-%d</a>`, c, c)
	}
	b.WriteString("</p>\n\n")

	b.WriteString("## What it means\n\n" + text(r.Description) + "\n\n")
	if r.Impact != "" {
		b.WriteString("## Impact\n\n" + text(r.Impact) + "\n\n")
	}
	switch {
	case r.Details != "": // an explanation, then "## How to fix it"
		b.WriteString("## How it works\n\n" + r.Details + "\n\n")
	case r.Remediation != "":
		b.WriteString("## How to fix it\n\n" + text(r.Remediation) + "\n\n")
	}

	if len(checks) > 0 {
		b.WriteString("## How yawast finds it\n\n")
		for _, m := range checks {
			level := levelNames[m.Intrusiveness]
			extra := ""
			if m.OptIn {
				extra = ", off by default (run it with `--enable " + m.ID + "`)"
			}
			fmt.Fprintf(&b, "The [`%s`](/checks/#%s) check (%s): %s It runs at the %s level%s.\n\n", m.ID, m.ID, text(m.Name),
				text(strings.TrimSpace(m.Description)), level, extra)
		}
	}

	if len(r.References) > 0 || len(r.CWE) > 0 {
		b.WriteString("## References\n\n")
		for _, ref := range r.References {
			title := ref.Title
			if title == "" {
				title = ref.URL
			}
			fmt.Fprintf(&b, "- [%s](%s)\n", title, ref.URL)
		}
		for _, c := range r.CWE {
			fmt.Fprintf(&b, "- [CWE-%d](https://cwe.mitre.org/data/definitions/%d.html)\n", c, c)
		}
		b.WriteString("\n")
	}

	// Related: other rules the same checks report.
	var related []string
	for _, m := range checks {
		for _, id := range m.Rules {
			if id != r.ID && !slices.Contains(related, id) {
				related = append(related, id)
			}
		}
	}
	sort.Strings(related)
	if len(related) > 0 {
		b.WriteString("## Related findings\n\n")
		for _, id := range related {
			if o, ok := cat.Get(id); ok {
				fmt.Fprintf(&b, "- [%s](/rules/%s/) (`%s`)\n", text(o.Name), id, id)
			}
		}
		b.WriteString("\n")
	}
	b.WriteString("[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)\n")
	b.WriteString("{% endraw %}\n")
	return b.String()
}
