package auth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sampleRecording = `{
  "title": "Sign in",
  "timeout": 7000,
  "steps": [
    {"type": "setViewport", "width": 1280, "height": 800, "deviceScaleFactor": 1, "isMobile": false, "hasTouch": false, "isLandscape": false},
    {"type": "navigate", "url": "https://app.example.com/login"},
    {"type": "click", "selectors": [["aria/Email"], ["#email"], "xpath///*[@id=\"email\"]"], "offsetX": 3, "offsetY": 4},
    {"type": "change", "value": "${user}", "selectors": [["#email"]]},
    {"type": "change", "value": "${password}", "selectors": [["my-login", "#pw"]]},
    {"type": "keyDown", "key": "Enter"},
    {"type": "keyUp", "key": "Enter"},
    {"type": "waitForElement", "selectors": [["text/Dashboard"]], "timeout": 15000},
    {"type": "waitForExpression", "expression": "document.cookie.includes('sid')"}
  ]
}`

func TestParseRecording(t *testing.T) {
	steps, err := ParseRecording([]byte(sampleRecording))
	if err != nil {
		t.Fatal(err)
	}
	var types []string
	for _, s := range steps {
		types = append(types, s.Type)
	}
	if got := strings.Join(types, ","); got != "navigate,click,change,change,keyDown,waitForElement,waitForExpression" {
		t.Fatalf("steps: %s", got)
	}
	if c := steps[1].Selectors; len(c) != 3 || c[2][0] != `xpath///*[@id="email"]` || c[0][0] != "aria/Email" {
		t.Fatalf("selectors: %q", c)
	}
	if steps[3].Selectors[0][0] != "my-login" || steps[3].Selectors[0][1] != "#pw" {
		t.Fatalf("a chain: %q", steps[3].Selectors)
	}
	if steps[0].Timeout != 7*time.Second || steps[5].Timeout != 15*time.Second {
		t.Fatalf("timeouts: %s %s", steps[0].Timeout, steps[5].Timeout)
	}
	for doc, want := range map[string]string{
		`{"title": "x"}`: "not a Chrome DevTools Recorder recording",
		`{"title": "x", "steps": [{"type": "setViewport"}]}`:                                "no steps to replay",
		`{"title": "x", "steps": [{"type": "navigate", "url": "/", "target": "popup"}]}`:    "another window",
		`{"title": "x", "steps": [{"type": "click", "selectors": [["#a"]], "frame": [0]}]}`: "in a frame",
		`{"title": "x", "steps": [{"type": "customStep", "name": "x"}]}`:                    "doesn't replay \"customStep\"",
		`{"title": "x", "steps": [{"type": "click", "selectors": []}]}`:                     "click needs selectors",
	} {
		if _, err := ParseRecording([]byte(doc)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v (want %q)", doc, err, want)
		}
	}
}

func TestParseScriptAccount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "login.json")
	if err := os.WriteFile(path, []byte(sampleRecording), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Parse([]byte(`
accounts:
  - script: {recording: "` + path + `", user: alice, password: pw}
  - name: hand
    script:
      user: bob
      password: pw2
      totp: JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP
      steps:
        - navigate: /sso
        - fill: {selector: "#u", value: "${user}"}
        - fill: {selector: "#otp", value: "${totp}"}
        - press: Enter
        - click: "text/Allow"
        - wait: "#dash"
        - until: "window.ready"
`))
	if err != nil {
		t.Fatal(err)
	}
	a := c.Primary()
	if a.Kind() != KindScript || !a.Browser() || !a.Renewable() || a.User() != "alice" || a.Password() != "pw" ||
		a.LoginURL() != "https://app.example.com/login" || len(a.Script.StepList()) != 7 {
		t.Fatalf("recording account: %s %q %q %d", a.Kind(), a.User(), a.LoginURL(), len(a.Script.StepList()))
	}
	h := c.Find("hand")
	if _, ok := h.TOTPKey(); !ok || h.LoginURL() != "/sso" || h.Script.StepList()[4].Selectors[0][0] != "text/Allow" {
		t.Fatalf("hand-written account: %+v", h.Script.StepList())
	}
	v, err := h.Script.Expand("${user}:${password}:${totp}", func() (string, error) { return "123456", nil })
	if err != nil || v != "bob:pw2:123456" {
		t.Fatalf("expand: %q %v", v, err)
	}
	for doc, want := range map[string]string{ //nolint:gosec // test configurations, not credentials
		`accounts: [{script: {user: a}}]`:                                                        "give recording",
		`accounts: [{script: {recording: x.json, steps: [{navigate: /}]}}]`:                      "not both",
		`accounts: [{script: {recording: /nonexistent/x.json}}]`:                                 "reading the recording",
		`accounts: [{script: {steps: [{fill: {selector: "#p", value: "${password}"}}]}}]`:        "give password",
		`accounts: [{script: {user: a, steps: [{fill: {selector: "#p", value: "${secret}"}}]}}]`: "${user}, ${password}, and ${totp}",
		`accounts: [{script: {steps: [{hover: "#x"}]}}]`:                                         "unknown step",
		`accounts: [{script: {steps: [{fill: {value: x}}]}}]`:                                    "fill takes {selector, value}",
		`accounts: [{script: {steps: [{navigate: /}]}, form: {user: a, password: b}}]`:           "one sign-in method",
	} {
		if _, err := Parse([]byte(doc)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v (want %q)", doc, err, want)
		}
	}
}
