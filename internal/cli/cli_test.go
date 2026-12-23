package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/scan"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func newTarget() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "PHP/5.0.4")
		w.Header().Add("Set-Cookie", "sid=1; Path=/")
		if strings.Contains(r.URL.Query().Get("id"), "'") {
			fmt.Fprint(w, "You have an error in your SQL syntax")
			return
		}
		fmt.Fprint(w, `<a href="/?id=1">x</a>`)
	}))
}

func execute(args ...string) (code int, stdout, stderr string) {
	var out, errb bytes.Buffer
	code = Execute(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestExitCodes(t *testing.T) {
	t.Parallel()
	srv := newTarget()
	defer srv.Close()

	if code, _, stderr := execute("scan", srv.URL); code != ExitOK {
		t.Errorf("no --fail-on: code %d, stderr %s", code, stderr)
	}
	if code, _, _ := execute("scan", srv.URL, "--fail-on", "high"); code != ExitFindings {
		t.Errorf("--fail-on high with SQLi: code %d", code)
	}
	// The target's PHP/5.0.4 banner is itself a high finding (unsupported
	// software), so exclude that check to test level gating alone.
	if code, _, _ := execute("scan", srv.URL, "--fail-on", "high", "--level", "passive", "--exclude", "software.*"); code != ExitOK {
		t.Errorf("--fail-on high, passive only: code %d", code)
	}
	if code, _, _ := execute("scan", srv.URL, "--fail-on", "high", "--level", "passive"); code != ExitFindings {
		t.Errorf("--fail-on high with unsupported PHP: code %d", code)
	}
	if code, _, _ := execute("scan", "http://127.0.0.1:1"); code != ExitFailure {
		t.Errorf("unreachable target: code %d", code)
	}
	if code, _, _ := execute("scan", srv.URL, "--level", "bogus"); code != ExitFailure {
		t.Errorf("bad flag value: code %d", code)
	}
	if code, _, _ := execute("scan", srv.URL, "--checks", "nope.*"); code != ExitFailure {
		t.Errorf("no checks selected: code %d", code)
	}
}

func TestFormats(t *testing.T) {
	t.Parallel()
	srv := newTarget()
	defer srv.Close()

	_, out, _ := execute("scan", srv.URL, "-f", "json")
	var rep struct {
		SchemaVersion string `json:"schema_version"`
		Findings      []struct {
			RuleID string `json:"rule_id"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil || rep.SchemaVersion == "" || len(rep.Findings) == 0 {
		t.Errorf("json: err=%v report=%+v", err, rep)
	}

	_, out, _ = execute("scan", srv.URL, "-f", "jsonl")
	var types []string
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		var ev struct{ Type string }
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatalf("jsonl line %q: %v", sc.Text(), err)
		}
		types = append(types, ev.Type)
	}
	if len(types) < 3 || types[0] != "scan.start" || types[len(types)-1] != "scan.done" {
		t.Errorf("jsonl event types = %v", types)
	}

	_, out, _ = execute("scan", srv.URL, "-f", "sarif")
	var sarif struct {
		Version string
		Runs    []struct {
			Results []struct{ RuleID string }
			Tool    struct {
				Driver struct{ Rules []struct{ ID string } }
			}
		}
	}
	if err := json.Unmarshal([]byte(out), &sarif); err != nil || sarif.Version != "2.1.0" ||
		len(sarif.Runs) != 1 || len(sarif.Runs[0].Results) == 0 || len(sarif.Runs[0].Tool.Driver.Rules) == 0 {
		t.Errorf("sarif: err=%v %+v", err, sarif)
	}

	_, out, _ = execute("scan", srv.URL)
	if !strings.Contains(out, "inject.sqli") {
		t.Errorf("text output missing finding:\n%s", out)
	}
}

func TestParseTarget(t *testing.T) {
	t.Parallel()
	u, err := scan.ParseTarget(scan.Web, "example.com", "")
	if err != nil || u.String() != "https://example.com/" {
		t.Errorf("got %v, %v", u, err)
	}
	for _, bad := range []string{"ftp://x", "http://"} {
		if _, err := scan.ParseTarget(scan.Web, bad, ""); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

func TestVersionData(t *testing.T) {
	t.Parallel()
	srv := newTarget()
	defer srv.Close()
	data := `{"format": 1, "products": {
		"php": {"latest": "8.6.0", "lines": {"8.6": {"latest": "8.6.0"}}}
	}}`

	file := t.TempDir() + "/versions.json"
	if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	dataSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, data) }))
	defer dataSrv.Close()

	for _, spec := range []string{file, dataSrv.URL} {
		code, out, stderr := execute("scan", srv.URL, "--level", "passive", "-f", "json", "--versions", spec)
		if code != ExitOK {
			t.Fatalf("%s: code %d: %s", spec, code, stderr)
		}
		var rep struct {
			DataSources []struct{ Name, Origin string } `json:"data_sources"`
			Findings    []struct {
				RuleID string `json:"rule_id"`
				Key    string `json:"key"`
			} `json:"findings"`
		}
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatal(err)
		}
		origin := ""
		for _, ds := range rep.DataSources {
			if ds.Name == "software-versions" {
				origin = ds.Origin
			}
		}
		if origin != spec {
			t.Errorf("data sources: %+v", rep.DataSources)
		}
		found := false
		for _, f := range rep.Findings {
			if f.RuleID == "software.unsupported" && f.Key == "php@5.0.4" {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: PHP/5.0.4 not reported as unsupported", spec)
		}
	}

	bad := t.TempDir() + "/bad.json"
	_ = os.WriteFile(bad, []byte(`{"format": 1, "products": {}}`), 0o600)
	if code, _, _ := execute("scan", srv.URL, "--versions", bad); code != ExitFailure {
		t.Errorf("invalid version data: code %d, want %d", code, ExitFailure)
	}
}

func TestOptInChecks(t *testing.T) {
	t.Parallel()
	srv := newTarget()
	defer srv.Close()
	status := func(args ...string) (string, string) {
		t.Helper()
		_, out, stderr := execute(append([]string{"scan", srv.URL, "--format", "json", "--checks", "recon.*,discovery.*"}, args...)...)
		var rep struct {
			Checks []struct{ ID, Status, Reason string } `json:"checks"`
		}
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatalf("report: %v (stderr %s)", err, stderr)
		}
		for _, c := range rep.Checks {
			if c.ID == "discovery.backups" {
				return c.Status, c.Reason
			}
		}
		return "", ""
	}
	if st, reason := status(); st != "skipped" || !strings.Contains(reason, "--enable") {
		t.Errorf("default: discovery.backups %s (%s), want skipped as opt-in", st, reason)
	}
	if st, _ := status("--enable", "discovery.backups"); st != "ok" {
		t.Errorf("--enable: discovery.backups %s, want ok", st)
	}
	if _, out, _ := execute("scan", srv.URL, "--checks", "recon.*,discovery.*"); !strings.Contains(out, "off by default (run with --enable): discovery.backups") {
		t.Errorf("text output does not mention the opt-in check:\n%s", out)
	}
	if _, out, _ := execute("checks", "list"); !strings.Contains(out, "off (--enable)") {
		t.Errorf("checks list does not mark opt-in checks:\n%s", out)
	}
}

func TestMaxPagesNote(t *testing.T) {
	t.Parallel()
	srv := newTarget()
	defer srv.Close()
	args := []string{"scan", srv.URL, "--checks", "recon.*,discovery.crawl", "--max-pages", "1"}

	_, out, _ := execute(append(args, "-f", "json")...)
	var rep struct {
		Checks []struct {
			ID    string
			Notes []string
		}
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	var notes []string
	for _, c := range rep.Checks {
		if c.ID == "discovery.crawl" {
			notes = c.Notes
		}
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "raise --max-pages") {
		t.Errorf("crawl notes = %v", notes)
	}

	if _, out, _ := execute(args...); !strings.Contains(out, "note (discovery.crawl): crawl stopped at the page limit (1)") {
		t.Errorf("text output:\n%s", out)
	}

	_, out, _ = execute(append(args, "-f", "sarif")...)
	var sarif struct {
		Runs []struct {
			Invocations []struct {
				ExecutionSuccessful bool `json:"executionSuccessful"`
				Notifications       []struct {
					Level   string
					Message struct{ Text string }
				} `json:"toolExecutionNotifications"`
			}
		}
	}
	if err := json.Unmarshal([]byte(out), &sarif); err != nil || len(sarif.Runs[0].Invocations) != 1 {
		t.Fatalf("sarif: %v", err)
	}
	inv := sarif.Runs[0].Invocations[0]
	// The page-limit note (and, for this local target, the rate note).
	limit := false
	for _, n := range inv.Notifications {
		limit = limit || (n.Level == "note" && strings.Contains(n.Message.Text, "page limit"))
	}
	if !inv.ExecutionSuccessful || !limit {
		t.Errorf("sarif invocation: %+v", inv)
	}

	if code, _, _ := execute("scan", srv.URL, "--max-pages", "0"); code != ExitFailure {
		t.Errorf("--max-pages 0: code %d", code)
	}
}

func TestCustomWordlist(t *testing.T) {
	t.Parallel()
	srv := newTarget()
	defer srv.Close()
	path := t.TempDir() + "/words.txt"
	if err := os.WriteFile(path, []byte("admin\nbackup\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"scan", srv.URL, "--checks", "recon.*,discovery.wordlist.files", "-f", "json"}
	code, out, stderr := execute(append(args, "--files-wordlist", path)...)
	if code != ExitOK {
		t.Fatalf("custom wordlist: code %d, stderr %s", code, stderr)
	}
	var rep struct {
		Checks []struct{ ID, Status string }
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	ran := false
	for _, c := range rep.Checks {
		ran = ran || (c.ID == "discovery.wordlist.files" && c.Status == "ok")
	}
	if !ran {
		t.Errorf("wordlist check did not run: %+v", rep.Checks)
	}
	if code, _, _ := execute(append(args, "--files-wordlist", path+".missing")...); code != ExitFailure {
		t.Errorf("missing wordlist: code %d", code)
	}
}

func TestObservationOutput(t *testing.T) {
	t.Parallel()
	srv := newTarget()
	defer srv.Close()

	_, out, _ := execute("scan", srv.URL, "-f", "json")
	var rep struct {
		SchemaVersion string `json:"schema_version"`
		Observations  []struct{ Kind, Subject, Value string }
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{}
	for _, o := range rep.Observations {
		kinds[o.Kind] = true
	}
	if rep.SchemaVersion != finding.SchemaVersion || !kinds["crawl"] || !kinds["technology"] || !kinds["injection.points"] {
		t.Errorf("schema %s, observation kinds %v", rep.SchemaVersion, kinds)
	}

	_, out, _ = execute("scan", srv.URL, "-f", "jsonl")
	if !strings.Contains(out, `"type":"observation"`) {
		t.Error("jsonl has no observation events")
	}

	_, out, _ = execute("scan", srv.URL)
	if !strings.Contains(out, "Observations:") || !strings.Contains(out, "technology") || !strings.Contains(out, "PHP 5.0.4 [language; unsupported]") {
		t.Errorf("text output:\n%s", out)
	}
}

func TestDangerousLevelWarns(t *testing.T) {
	t.Parallel()
	srv := newTarget()
	defer srv.Close()
	code, stdout, stderr := execute("scan", srv.URL, "--level", "dangerous", "--checks", "recon.root")
	if code != ExitOK || !strings.Contains(stderr, "WARNING: --level dangerous") || !strings.Contains(stderr, "No dangerous checks") {
		t.Errorf("code %d, stderr %s", code, stderr)
	}
	if !strings.Contains(stdout, "DANGEROUS:") {
		t.Errorf("the report does not say the scan allowed dangerous checks: %s", stdout)
	}
	if _, _, stderr := execute("scan", srv.URL, "--checks", "recon.root"); strings.Contains(stderr, "dangerous") {
		t.Errorf("warned at the default level: %s", stderr)
	}
	if code, _, stderr := execute("mcp", "--max-level", "dangerous"); code != ExitFailure || !strings.Contains(stderr, "not available to agents") {
		t.Errorf("mcp --max-level dangerous: code %d, %s", code, stderr)
	}
}

// TestReportPDF renders a saved report as PDF, and refuses before scanning
// when there's no browser to print it with.
func TestReportPDF(t *testing.T) {
	dir := t.TempDir()
	rep := filepath.Join(dir, "r.json")
	if err := os.WriteFile(rep, []byte(`{"schema_version":"1","target":"https://example.com/","findings":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := execute("report", rep, "-f", "pdf", "--browser", "/nonexistent/chrome", "-o", filepath.Join(dir, "x.pdf"))
	if code != ExitFailure || !strings.Contains(errOut, "Chrome or Chromium") {
		t.Fatalf("no browser: code %d, %q", code, errOut)
	}
	if code, _, errOut := execute("scan", "https://example.com/", "-f", "pdf", "--browser", "/nonexistent/chrome", "-o", filepath.Join(dir, "y.pdf")); code != ExitFailure || !strings.Contains(errOut, "Chrome or Chromium") {
		t.Fatalf("scan, no browser: code %d, %q", code, errOut)
	}
	if browser.Find("") == "" {
		t.Skip("no Chrome or Chromium")
	}
	out := filepath.Join(dir, "r.pdf")
	if code, _, errOut := execute("report", rep, "-f", "pdf", "-o", out); code != ExitOK {
		t.Fatalf("code %d: %s", code, errOut)
	}
	if b, err := os.ReadFile(out); err != nil || !bytes.HasPrefix(b, []byte("%PDF-")) { //nolint:gosec // the test's own file
		t.Fatalf("not a PDF (%v)", err)
	}
}
