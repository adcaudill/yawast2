package output

import (
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/pkg/finding"
)

//go:embed html.tmpl
var htmlTemplate string

// htmlWriter renders a self-contained HTML report: a summary, then each
// finding with what a penetration test report needs to support it (the
// rule's description, impact, and remediation, the location, and the
// evidence, with the HTTP request and response as raw messages and the
// matched text marked), and an appendix of checks and observations. It
// needs no network access to view, and prints cleanly.
type htmlWriter struct{ w io.Writer }

func (*htmlWriter) OnEvent(finding.Event) {}

var htmlTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"upper":         strings.ToUpper,
	"lower":         func(v any) string { return strings.ToLower(fmt.Sprint(v)) },
	"add1":          func(i int) int { return i + 1 },
	"dangerousNote": func() string { return dangerousNote },
}).Parse(htmlTemplate))

// excerptAround is how much of a long body is shown around the match.
const excerptAround = 1200

type htmlMessage struct {
	Label string
	// Before, Match, and After are the raw message split at the highlight
	// (Match is empty when it does not occur); Omitted counts bytes left
	// out of a long message's excerpt, which Full holds whole.
	Before, Match, After string
	OmittedBefore        int
	OmittedAfter         int
	Full                 string
	Truncated            bool
}

type htmlFinding struct {
	finding.Finding
	Anchor   string
	Rule     finding.Rule
	RuleURL  string
	Data     [][2]string
	Messages []htmlMessage
	Status   string // suppressed, unchanged, or new
}

// htmlRequirement is a compliance requirement and links to its findings.
type htmlRequirement struct {
	finding.ComplianceRequirement
	Label string
	Links []htmlLink
}

type htmlLink struct{ Anchor, Title string }

type htmlReport struct {
	*finding.Report
	Findings []htmlFinding
	// Compliance is the report framed by a compliance scheme, its
	// requirements linked to their findings.
	ComplianceTitle  string
	ComplianceCounts string
	Requirements     []htmlRequirement
	Counts           [][2]string // severity, count, most severe first
	Active           int
	Duration         string
	Observations     []finding.Observation
}

func (h *htmlWriter) Finish(r *finding.Report) error {
	rules := map[string]finding.Rule{}
	for _, rule := range r.Rules {
		rules[rule.ID] = rule
	}
	fs := append([]finding.Finding(nil), r.Findings...)
	// Most severe first; within a severity, new findings, then unchanged,
	// then suppressed.
	rank := func(f finding.Finding) int {
		switch {
		case f.Suppression != nil:
			return 2
		case f.BaselineState == finding.BaselineUnchanged:
			return 1
		}
		return 0
	}
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].Severity != fs[j].Severity {
			return fs[i].Severity > fs[j].Severity
		}
		return rank(fs[i]) < rank(fs[j])
	})
	view := htmlReport{Report: r, Duration: r.FinishedAt.Sub(r.StartedAt).Round(1e9).String(), Observations: r.Observations}
	counts := map[finding.Severity]int{}
	for i, f := range fs {
		hf := htmlFinding{Finding: f, Anchor: fmt.Sprintf("finding-%d", i+1), Rule: rules[f.RuleID],
			RuleURL: "https://yawast.com/rules/" + f.RuleID + "/", Status: "new"}
		switch {
		case f.Suppression != nil:
			hf.Status = "suppressed"
		case f.BaselineState == finding.BaselineUnchanged:
			hf.Status = "unchanged"
		default:
			counts[f.Severity]++
			view.Active++
		}
		keys := make([]string, 0, len(f.Evidence.Data))
		for k := range f.Evidence.Data {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			hf.Data = append(hf.Data, [2]string{k, f.Evidence.Data[k]})
		}
		hf.Messages = append(hf.Messages, exchangeMessages(f.Evidence.Label, f.Evidence.Request, f.Evidence.Response,
			f.Evidence.Highlight, f.Evidence.Payload)...)
		for _, x := range f.Evidence.Related {
			hf.Messages = append(hf.Messages, exchangeMessages(x.Label, x.Request, x.Response, x.Highlight, "")...)
		}
		view.Findings = append(view.Findings, hf)
	}
	for s := finding.SeverityCritical; s >= finding.SeverityInfo; s-- {
		if counts[s] > 0 {
			view.Counts = append(view.Counts, [2]string{s.String(), fmt.Sprint(counts[s])})
		}
	}
	if c := r.Compliance; c != nil {
		view.ComplianceTitle, view.ComplianceCounts = complianceTitle(c), complianceCounts(c)
		byPrint := map[string]htmlFinding{}
		for _, f := range view.Findings {
			byPrint[f.Fingerprint] = f
		}
		for _, req := range c.Requirements {
			hr := htmlRequirement{ComplianceRequirement: req, Label: complianceLabel(req.Status)}
			for _, fp := range req.Findings {
				if f, ok := byPrint[fp]; ok {
					hr.Links = append(hr.Links, htmlLink{Anchor: f.Anchor, Title: f.Title})
				}
			}
			view.Requirements = append(view.Requirements, hr)
		}
	}
	return htmlTmpl.Execute(h.w, view)
}

// exchangeMessages renders a request and response, labeled ("Request", or
// "False condition: request").
func exchangeMessages(label string, req, resp *finding.HTTPMessage, highlight, payload string) []htmlMessage {
	name := func(what string) string {
		if label == "" {
			return strings.ToUpper(what[:1]) + what[1:]
		}
		return label + ": " + what
	}
	var out []htmlMessage
	if req != nil {
		out = append(out, message(name("request"), rawRequest(req), highlight, payload, req.Truncated))
	}
	if resp != nil && (resp.Status != 0 || resp.Body != "" || len(resp.Headers) > 0) {
		out = append(out, message(name("response"), rawResponse(resp), highlight, "", resp.Truncated))
	}
	return out
}

// message splits a raw HTTP message at the first occurrence of the
// highlight (or, failing that, the payload). A long message is shown as an
// excerpt around the match, with the whole message in Full.
func message(label, raw, highlight, payload string, truncated bool) htmlMessage {
	m := htmlMessage{Label: label, Before: raw, Truncated: truncated}
	mark := highlight
	i := -1
	if mark != "" {
		i = strings.Index(raw, mark)
	}
	if i < 0 && payload != "" {
		mark, i = payload, strings.Index(raw, payload)
	}
	if i < 0 {
		return m
	}
	m.Before, m.Match, m.After = raw[:i], raw[i:i+len(mark)], raw[i+len(mark):]
	if len(m.Before) > excerptAround || len(m.After) > excerptAround {
		m.Full = raw
	}
	if len(m.Before) > excerptAround {
		m.OmittedBefore = len(m.Before) - excerptAround
		m.Before = m.Before[m.OmittedBefore:]
	}
	if len(m.After) > excerptAround {
		m.OmittedAfter = len(m.After) - excerptAround
		m.After = m.After[:excerptAround]
	}
	return m
}

func headerLines(b *strings.Builder, h map[string][]string) {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range h[k] {
			fmt.Fprintf(b, "%s: %s\n", k, v)
		}
	}
}

// rawRequest renders a request as it would appear on the wire (HTTP/1.1).
func rawRequest(m *finding.HTTPMessage) string {
	var b strings.Builder
	target, host := m.URL, ""
	if u, err := url.Parse(m.URL); err == nil && u.Host != "" {
		target, host = u.RequestURI(), u.Host
	}
	method := m.Method
	if method == "" {
		method = "GET"
	}
	fmt.Fprintf(&b, "%s %s HTTP/1.1\n", method, target)
	if _, ok := m.Headers["Host"]; !ok && host != "" {
		fmt.Fprintf(&b, "Host: %s\n", host)
	}
	headerLines(&b, m.Headers)
	if m.Body != "" {
		b.WriteString("\n" + m.Body)
	}
	return b.String()
}

func rawResponse(m *finding.HTTPMessage) string {
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\n", m.Status, http.StatusText(m.Status))
	headerLines(&b, m.Headers)
	if m.Body != "" {
		b.WriteString("\n" + m.Body)
	}
	return b.String()
}
