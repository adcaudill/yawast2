package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/pkg/finding"
)

func writeFile(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// sqliOnly runs the header checks, which report newTarget's X-Powered-By (low).
const sqliOnly = "checks: [recon.root, http.headers]\nfail-on: low\nformat: json\n"

func TestConfigFile(t *testing.T) {
	srv := newTarget()
	defer srv.Close()

	// The target and settings come from the file; ${NAME} is expanded.
	t.Setenv("YAWAST_TEST_TARGET", srv.URL)
	cfg := writeFile(t, "yawast.yaml", "target: ${YAWAST_TEST_TARGET}\n"+sqliOnly)
	code, out, stderr := execute("scan", "--config", cfg)
	if code != ExitFindings {
		t.Fatalf("code %d, stderr %s", code, stderr)
	}
	var rep finding.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil || len(rep.Findings) == 0 || !strings.HasPrefix(rep.Findings[0].RuleID, "http.headers.") {
		t.Fatalf("report: %v %s", err, out)
	}

	// The command line wins over the file.
	if code, _, _ := execute("scan", "--config", cfg, "--fail-on", "none"); code != ExitOK {
		t.Errorf("--fail-on none on the command line: code %d", code)
	}
	// Lists keep commas inside elements (a regular expression).
	cfg2 := writeFile(t, "scope.yaml", "target: "+srv.URL+"/a/\n"+sqliOnly+"exclude-url: ['re:/a{1,3}/']\n")
	if code, _, stderr := execute("scan", "--config", cfg2); code != ExitFailure || !strings.Contains(stderr, "outside") {
		t.Errorf("excluded by a regular expression with a comma: code %d, %s", code, stderr)
	}

	for name, body := range map[string]string{
		"unknown key":   "target: " + srv.URL + "\nspeed: fast\n",
		"unset env":     "target: ${YAWAST_TEST_UNSET_VARIABLE}\n",
		"list for flag": "target: " + srv.URL + "\nlevel: [safe]\n",
	} {
		if code, _, stderr := execute("scan", "--config", writeFile(t, "bad.yaml", body)); code != ExitFailure {
			t.Errorf("%s: code %d, stderr %s", name, code, stderr)
		}
	}
	if code, _, _ := execute("scan"); code != ExitFailure {
		t.Errorf("no target: code %d", code)
	}
}

func TestIgnoreAndBaseline(t *testing.T) {
	t.Parallel()
	srv := newTarget()
	defer srv.Close()
	args := []string{"scan", srv.URL, "--checks", "recon.root,http.headers", "--fail-on", "low", "--format", "json"}

	// An ignore rule suppresses the finding: it stays in the report, marked,
	// and no longer fails the build.
	ign := writeFile(t, "ignore.yaml", "- rule: http.headers.*\n  url: /\n  reason: test fixture, not a real app\n")
	code, out, _ := execute(append(args, "--ignore-file", ign)...)
	var rep finding.Report
	_ = json.Unmarshal([]byte(out), &rep)
	if code != ExitOK || len(rep.Findings) == 0 || rep.Findings[0].Suppression == nil || rep.Stats.Suppressed != len(rep.Findings) {
		t.Errorf("ignored: code %d, %s", code, out)
	}
	// An expired rule does not apply, and says so.
	old := writeFile(t, "old.yaml", "ignore:\n  - rule: http.*\n    reason: accepted until fixed\n    expires: 2020-01-01\n")
	if code, _, stderr := execute(append(args, "--ignore-file", old)...); code != ExitFindings || !strings.Contains(stderr, "expired") {
		t.Errorf("expired: code %d, stderr %s", code, stderr)
	}
	if code, _, _ := execute(append(args, "--ignore-file", writeFile(t, "noreason.yaml", "- rule: http.headers.*\n"))...); code != ExitFailure {
		t.Errorf("no reason: code %d", code)
	}

	// A baseline: the same findings are unchanged, and pass.
	base := writeFile(t, "base.json", func() string { _, o, _ := execute(args...); return o }())
	code, out, _ = execute(append(args, "--baseline", base)...)
	rep = finding.Report{}
	_ = json.Unmarshal([]byte(out), &rep)
	if code != ExitOK || rep.Stats.Unchanged == 0 || rep.Findings[0].BaselineState != finding.BaselineUnchanged {
		t.Errorf("baseline: code %d, %s", code, out)
	}
	// Against an empty baseline, they are new, and fail.
	empty := writeFile(t, "empty.json", `{"schema_version":"1.5.0","findings":[]}`)
	if code, _, _ := execute(append(args, "--baseline", empty)...); code != ExitFindings {
		t.Errorf("new against an empty baseline: code %d", code)
	}
	// SARIF carries both.
	_, sarif, _ := execute("scan", srv.URL, "--checks", "recon.root,http.headers", "--format", "sarif", "--ignore-file", ign, "--baseline", base)
	if !strings.Contains(sarif, `"baselineState": "unchanged"`) || !strings.Contains(sarif, `"kind": "external"`) {
		t.Errorf("SARIF: %s", sarif)
	}
	// Text lists new findings only.
	_, text, _ := execute("scan", srv.URL, "--checks", "recon.root,http.headers", "--baseline", base)
	if !strings.Contains(text, "No new findings.") || !strings.Contains(text, "unchanged from the baseline") {
		t.Errorf("text: %s", text)
	}
}

func TestReportCommand(t *testing.T) {
	t.Parallel()
	srv := newTarget()
	defer srv.Close()
	report := writeFile(t, "r.json", func() string {
		_, out, _ := execute("scan", srv.URL, "--checks", "recon.root,http.headers", "--format", "json")
		return out
	}())
	for format, want := range map[string]string{"markdown": "## yawast:", "junit": "<testsuites", "sarif": `"version": "2.1.0"`, "text": "findings"} {
		if code, out, stderr := execute("report", report, "--format", format); code != ExitOK || !strings.Contains(out, want) {
			t.Errorf("%s: code %d, %s %s", format, code, stderr, out)
		}
	}
	if code, _, _ := execute("report", writeFile(t, "x.json", `{"a":1}`)); code != ExitFailure {
		t.Errorf("not a report: code %d", code)
	}
}

// The configuration file's auth section names the accounts to sign in as;
// secrets come from the environment.
func TestConfigAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "cfg-key-123456" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>hi</body></html>"))
	}))
	defer srv.Close()
	t.Setenv("YAWAST_TEST_KEY", "cfg-key-123456")
	body := "target: " + srv.URL + "\nchecks: [recon.root, auth.login]\nformat: json\n" +
		"auth:\n  accounts:\n    - name: ci\n      headers: {X-API-Key: {env: YAWAST_TEST_KEY}}\n"
	cfg := writeFile(t, "auth.yaml", body)
	code, out, stderr := execute("scan", "--config", cfg)
	if code != ExitOK {
		t.Fatalf("code %d, stderr %s", code, stderr)
	}
	if !strings.Contains(out, `"auth.session"`) || !strings.Contains(out, `"account": "ci"`) || strings.Contains(out, "cfg-key-123456") {
		t.Fatalf("report: %s", out)
	}
	// One place for accounts.
	if code, _, stderr := execute("scan", "--config", cfg, "--login-user", "bob", "--login-password", "x"); code != ExitFailure ||
		!strings.Contains(stderr, "can't be used with an auth section") {
		t.Errorf("--login-user with auth: code %d, %s", code, stderr)
	}
	for name, auth := range map[string]string{
		"misspelled key": "auth:\n  accounts:\n    - name: ci\n      header: {X-API-Key: x}\n",
		"unset variable": "auth:\n  accounts:\n    - bearer: {env: YAWAST_TEST_UNSET_VARIABLE}\n",
	} {
		bad := writeFile(t, "bad.yaml", "target: "+srv.URL+"\n"+auth)
		if code, _, stderr := execute("scan", "--config", bad); code != ExitFailure || !strings.Contains(stderr, "auth") {
			t.Errorf("%s: code %d, %s", name, code, stderr)
		}
	}
}

// yawast auth passkey register checks its arguments before signing in.
func TestPasskeyRegisterArgs(t *testing.T) {
	t.Parallel()
	existing := writeFile(t, "have.json", "{}")
	for name, args := range map[string][]string{
		"no out":       {"auth", "passkey", "register", "https://app.example.com/settings"},
		"existing out": {"auth", "passkey", "register", "https://app.example.com/settings", "--out", existing},
		"page not URL": {"auth", "passkey", "register", "settings", "--out", existing + ".new"},
		"no account":   {"auth", "passkey", "register", "https://app.example.com/settings", "--out", existing + ".new"},
	} {
		code, _, stderr := execute(args...)
		if code != ExitFailure || stderr == "" {
			t.Errorf("%s: code %d, %s", name, code, stderr)
		}
	}
	if _, _, stderr := execute("auth", "passkey", "register", "https://app.example.com/settings", "--out", existing); !strings.Contains(stderr, "--force") {
		t.Errorf("existing file: %s", stderr)
	}
}
