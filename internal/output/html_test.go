package output

import (
	"bytes"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/pkg/finding"
)

func TestHTMLReport(t *testing.T) {
	rep := sampleReport()
	xss := `<script>alert(1)</script>`
	long := strings.Repeat("a", 3000) + "You have an error in your SQL syntax" + strings.Repeat("b", 3000)
	rep.Findings[1].Evidence = finding.Evidence{
		Payload: xss, Highlight: "You have an error in your SQL syntax", Data: map[string]string{"technique": "error-based"},
		Request:  &finding.HTTPMessage{Method: "GET", URL: "https://staging.example.com/p?id=1%27", Headers: map[string][]string{"Cookie": {"session=[redacted]"}}},
		Response: &finding.HTTPMessage{Status: 500, Headers: map[string][]string{"Content-Type": {"text/html"}}, Body: long},
	}
	rep.Findings[1].Evidence.Label = "False condition (' AND 1=2)"
	rep.Findings[1].Evidence.Related = []finding.Exchange{{Label: "True condition (' AND 1=1)",
		Request: &finding.HTTPMessage{Method: "GET", URL: "https://staging.example.com/p?id=1"}, Response: &finding.HTTPMessage{Status: 200, Body: "ok"}}}
	rep.Rules = []finding.Rule{{ID: "inject.sqli", Name: "SQL Injection", Severity: finding.SeverityHigh, Description: "desc <b>",
		Impact: "An attacker can read data.", Remediation: "Use parameters.", CWE: []int{89}}}
	var b bytes.Buffer
	w, _ := New("html", &b)
	if err := w.Finish(rep); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"<title>yawast report: https://staging.example.com/</title>",
		`<b>2</b><span>findings</span>`, // suppressed and unchanged are not counted
		"&lt;script&gt;alert(1)&lt;/script&gt;",
		"desc &lt;b&gt;",
		"<h4>Impact</h4><p>An attacker can read data.</p>",
		`href="https://yawast.com/rules/inject.sqli/"`,
		"https://cwe.mitre.org/data/definitions/89.html",
		"GET /p?id=1%27 HTTP/1.1\nHost: staging.example.com\nCookie: session=[redacted]",
		"HTTP/1.1 500 Internal Server Error",
		"False condition (&#39; AND 1=2): request", "True condition (&#39; AND 1=1): response",
		"<mark>You have an error in your SQL syntax</mark>",
		"bytes before]", "more bytes]", `<pre class="full">`,
		`<span class="state">suppressed</span>`, "analytics cookie",
		"<code>inject.cmdi</code>", // the appendix
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(out, xss) {
		t.Error("the payload is not escaped")
	}
	// Most severe first; the suppressed low finding after the active one.
	if i, j, k := strings.Index(out, "1. SQL Injection"), strings.Index(out, "2. CSP Missing"), strings.Index(out, "No HttpOnly"); i < 0 || j < i || k < 0 {
		t.Error("order")
	}
}

func TestDangerousLevelInReports(t *testing.T) {
	rep := sampleReport()
	rep.Level = "dangerous"
	for format, want := range map[string]string{"text": "DANGEROUS:", "markdown": "[!CAUTION]", "html": "Dangerous checks allowed"} {
		var b bytes.Buffer
		w, _ := New(format, &b)
		if err := w.Finish(rep); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), want) {
			t.Errorf("%s: no warning", format)
		}
	}
	rep.Level = "safe"
	var b bytes.Buffer
	w, _ := New("html", &b)
	_ = w.Finish(rep)
	if strings.Contains(b.String(), "Dangerous checks allowed") {
		t.Error("warned at the safe level")
	}
}
