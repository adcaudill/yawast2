package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/pkg/finding"
)

// A check that crashed (a panic the engine recovered) is told apart from
// one that failed, in every format that lists failures.
func TestCrashedCheck(t *testing.T) {
	t.Parallel()
	report := func() *finding.Report {
		r := sampleReport()
		r.Checks = append(r.Checks, finding.CheckResult{ID: "auth.login", Status: finding.CheckError,
			Reason: finding.PanicPrefix + "runtime error: invalid memory address or nil pointer dereference\ngoroutine 86 [running]:"})
		return r
	}
	out := func(format string) string {
		var b bytes.Buffer
		w, err := New(format, &b)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Finish(report()); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}

	text := out("text")
	if !strings.Contains(text, "check auth.login crashed: panic: runtime error") || !strings.Contains(text, "a bug in yawast") ||
		!strings.Contains(text, "check inject.cmdi failed: boom") || strings.Contains(text, "goroutine") {
		t.Errorf("text:\n%s", text)
	}
	if md := out("markdown"); !strings.Contains(md, "`auth.login` (crashed: a bug in yawast)") || !strings.Contains(md, "`inject.cmdi`") {
		t.Errorf("markdown:\n%s", md)
	}
	if h := out("html"); !strings.Contains(h, "crashed (a bug in yawast") {
		t.Error("html: the crash isn't marked")
	}
	var s struct {
		Runs []struct {
			Invocations []struct {
				ExecutionSuccessful bool `json:"executionSuccessful"`
				Notifications       []struct {
					Message struct{ Text string } `json:"message"`
				} `json:"toolExecutionNotifications"`
			} `json:"invocations"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(out("sarif")), &s); err != nil {
		t.Fatal(err)
	}
	inv := s.Runs[0].Invocations[0]
	if inv.ExecutionSuccessful {
		t.Error("sarif: a crash left executionSuccessful true")
	}
	crashed := false
	for _, n := range inv.Notifications {
		crashed = crashed || strings.HasPrefix(n.Message.Text, "check crashed (a bug in yawast): panic:")
	}
	if !crashed {
		t.Errorf("sarif notifications: %+v", inv.Notifications)
	}

	// An ordinary failure alone leaves SARIF's run successful, as before.
	var b bytes.Buffer
	w, _ := New("sarif", &b)
	if err := w.Finish(sampleReport()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `"executionSuccessful": true`) {
		t.Error("sarif: an ordinary check failure made the run unsuccessful")
	}
}

func TestCrashed(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		r    finding.CheckResult
		want bool
	}{
		{finding.CheckResult{Status: finding.CheckError, Reason: finding.PanicPrefix + "x"}, true},
		{finding.CheckResult{Status: finding.CheckError, Reason: "dial tcp: connection refused"}, false},
		{finding.CheckResult{Status: finding.CheckSkipped, Reason: finding.PanicPrefix + "x"}, false},
	} {
		if got := c.r.Crashed(); got != c.want {
			t.Errorf("%+v: %v", c.r, got)
		}
	}
}
