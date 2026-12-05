package output

import (
	"encoding/xml"
	"fmt"
	"io"
	"strings"

	"github.com/adcaudill/yawast2/pkg/finding"
)

// junitWriter renders JUnit XML for CI systems' test report views (GitLab,
// Jenkins, Azure DevOps): each finding is a failed test case (suppressed or
// unchanged ones are skipped), each check with no findings a passing one,
// and each check that failed an error.
type junitWriter struct{ w io.Writer }

func (*junitWriter) OnEvent(finding.Event) {}

type junitSuites struct {
	XMLName xml.Name     `xml:"testsuites"`
	Name    string       `xml:"name,attr"`
	Suites  []junitSuite `xml:"testsuite"`
}

type junitSuite struct {
	Name     string      `xml:"name,attr"`
	Tests    int         `xml:"tests,attr"`
	Failures int         `xml:"failures,attr"`
	Errors   int         `xml:"errors,attr"`
	Skipped  int         `xml:"skipped,attr"`
	Time     string      `xml:"time,attr"`
	Cases    []junitCase `xml:"testcase"`
}

type junitCase struct {
	Name      string        `xml:"name,attr"`
	ClassName string        `xml:"classname,attr"`
	Failure   *junitMessage `xml:"failure,omitempty"`
	Error     *junitMessage `xml:"error,omitempty"`
	Skipped   *junitMessage `xml:"skipped,omitempty"`
}

type junitMessage struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr,omitempty"`
	Text    string `xml:",chardata"`
}

func (j *junitWriter) Finish(r *finding.Report) error {
	suite := junitSuite{Name: "yawast " + r.Target, Time: fmt.Sprintf("%.3f", r.FinishedAt.Sub(r.StartedAt).Seconds())}
	byCheck := map[string]int{}
	for _, f := range r.Findings {
		byCheck[f.CheckID]++
		name := f.Title + " at " + f.Location.URL
		if f.Location.Parameter != "" {
			name += " (" + f.Location.Parameter + ")"
		} else if f.Key != "" {
			name += " (" + f.Key + ")"
		}
		c := junitCase{Name: name, ClassName: f.RuleID}
		detail := fmt.Sprintf("%s\nseverity: %s\nfingerprint: %s", f.Location.URL, f.Severity, f.Fingerprint)
		if f.Evidence.Highlight != "" {
			detail += "\nevidence: " + f.Evidence.Highlight
		}
		switch {
		case f.Suppression != nil:
			c.Skipped = &junitMessage{Message: "suppressed: " + f.Suppression.Reason}
			suite.Skipped++
		case f.BaselineState == finding.BaselineUnchanged:
			c.Skipped = &junitMessage{Message: "unchanged from the baseline"}
			suite.Skipped++
		default:
			c.Failure = &junitMessage{Message: f.Title, Type: f.Severity.String(), Text: detail}
			suite.Failures++
		}
		suite.Cases = append(suite.Cases, c)
	}
	for _, ch := range r.Checks {
		if byCheck[ch.ID] > 0 {
			continue
		}
		c := junitCase{Name: ch.ID, ClassName: "check"}
		switch ch.Status {
		case finding.CheckError:
			c.Error = &junitMessage{Message: strings.SplitN(ch.Reason, "\n", 2)[0], Text: ch.Reason}
			suite.Errors++
		case finding.CheckSkipped:
			c.Skipped = &junitMessage{Message: ch.Reason}
			suite.Skipped++
		}
		suite.Cases = append(suite.Cases, c)
	}
	suite.Tests = len(suite.Cases)
	if _, err := io.WriteString(j.w, xml.Header); err != nil {
		return err
	}
	enc := xml.NewEncoder(j.w)
	enc.Indent("", "  ")
	if err := enc.Encode(junitSuites{Name: "yawast", Suites: []junitSuite{suite}}); err != nil {
		return err
	}
	_, err := io.WriteString(j.w, "\n")
	return err
}
