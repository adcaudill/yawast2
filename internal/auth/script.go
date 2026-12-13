package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Script signs in by replaying steps in the headless browser: a sign-in
// recorded with Chrome DevTools' Recorder (exported as JSON), or steps
// written by hand. For sign-ins a form can't describe: single sign-on
// through an identity provider, extra fields, a consent page, a menu to
// open first.
//
// Values in the steps may name the account's own: ${user}, ${password},
// and ${totp} (the authenticator's code when the step runs), so the
// recording holds no secret.
//
//	script:
//	  recording: login.json        # Chrome DevTools Recorder, Export as JSON
//	  user: alice
//	  password: {env: ALICE_PASSWORD}
//
//	script:
//	  steps:
//	    - navigate: /login
//	    - fill: {selector: "#email", value: "${user}"}
//	    - fill: {selector: "#password", value: "${password}"}
//	    - click: "button[type=submit]"
//	    - wait: "#dashboard"
type Script struct {
	Recording   string       `yaml:"recording,omitempty" json:"recording,omitempty"`
	Steps       []ScriptStep `yaml:"steps,omitempty" json:"steps,omitempty"`
	User        string       `yaml:"user,omitempty" json:"user,omitempty"`
	Password    Secret       `yaml:"password,omitempty" json:"password,omitzero"`
	TOTP        *Secret      `yaml:"totp,omitempty" json:"totp,omitempty"`
	OnePassword *OnePassword `yaml:"1password,omitempty" json:"1password,omitempty"`

	loaded   []ScriptStep // the recording's steps, or Steps
	resolved bool
}

// Step types, as Chrome's Recorder names them.
const (
	StepNavigate          = "navigate"
	StepClick             = "click"
	StepDoubleClick       = "doubleClick"
	StepChange            = "change"
	StepKeyDown           = "keyDown"
	StepWaitForElement    = "waitForElement"
	StepWaitForExpression = "waitForExpression"
)

// ignoredSteps are Recorder steps that don't change what a sign-in does
// (the window's size, scrolling, hovering, the key's release).
var ignoredSteps = map[string]bool{"setViewport": true, "scroll": true, "hover": true, "keyUp": true, "close": true,
	"emulateNetworkConditions": true}

// ScriptStep is one step of a script.
type ScriptStep struct {
	Type string
	URL  string
	// Selectors are alternatives, tried in turn; each a chain of selectors
	// from an ancestor to the element (crossing shadow roots), each CSS or
	// prefixed aria/, xpath/, text/, or pierce/, as the Recorder writes them.
	Selectors  [][]string
	Value      string
	Key        string
	Expression string
	Timeout    time.Duration
}

// Steps returns the script's steps: its recording's, or those written.
func (s *Script) StepList() []ScriptStep { return s.loaded }

// recording is a Recorder export, as far as yawast reads it.
type recording struct {
	Title   string            `json:"title"`
	Timeout float64           `json:"timeout"`
	Steps   []json.RawMessage `json:"steps"`
}

type recordedStep struct {
	Type       string            `json:"type"`
	URL        string            `json:"url"`
	Selectors  []json.RawMessage `json:"selectors"`
	Value      string            `json:"value"`
	Key        string            `json:"key"`
	Expression string            `json:"expression"`
	Timeout    float64           `json:"timeout"`
	Target     string            `json:"target"`
	Frame      []int             `json:"frame"`
	Name       string            `json:"name"`
}

// ParseRecording reads a Chrome DevTools Recorder export (JSON).
func ParseRecording(b []byte) ([]ScriptStep, error) {
	var r recording
	if err := json.Unmarshal(b, &r); err != nil || r.Steps == nil {
		return nil, errors.New("not a Chrome DevTools Recorder recording (JSON with steps; in the Recorder, Export as JSON)")
	}
	var out []ScriptStep
	for i, raw := range r.Steps {
		var rs recordedStep
		if err := json.Unmarshal(raw, &rs); err != nil {
			return nil, fmt.Errorf("step %d: %w", i+1, err)
		}
		if ignoredSteps[rs.Type] {
			continue
		}
		if rs.Target != "" && rs.Target != "main" {
			return nil, fmt.Errorf("step %d (%s) is in another window or tab (%s), which yawast doesn't replay", i+1, rs.Type, rs.Target)
		}
		if len(rs.Frame) > 0 {
			return nil, fmt.Errorf("step %d (%s) is in a frame, which yawast doesn't replay", i+1, rs.Type)
		}
		st := ScriptStep{Type: rs.Type, URL: rs.URL, Value: rs.Value, Key: rs.Key, Expression: rs.Expression,
			Timeout: time.Duration(max(rs.Timeout, r.Timeout) * float64(time.Millisecond))}
		for _, sel := range rs.Selectors {
			var one string
			var chain []string
			switch {
			case json.Unmarshal(sel, &one) == nil:
				chain = []string{one}
			case json.Unmarshal(sel, &chain) == nil:
			default:
				return nil, fmt.Errorf("step %d: a selector is a string or a list of strings", i+1)
			}
			st.Selectors = append(st.Selectors, chain)
		}
		if err := st.validate(); err != nil {
			return nil, fmt.Errorf("step %d: %w", i+1, err)
		}
		out = append(out, st)
	}
	if len(out) == 0 {
		return nil, errors.New("the recording has no steps to replay")
	}
	return out, nil
}

// UnmarshalYAML reads a step written by hand: a mapping of one key.
//
//	navigate: <url>
//	click: <selector>
//	fill: {selector: <selector>, value: <value>}
//	press: <key>               # Enter, Tab, ...
//	wait: <selector>           # until the element is shown
//	until: <JavaScript>        # until the expression is true
func (s *ScriptStep) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.MappingNode || len(n.Content) != 2 {
		return errors.New("a step is one of navigate, click, fill, press, wait, or until, as a mapping of one key")
	}
	key, val := n.Content[0].Value, n.Content[1]
	str := func() (string, error) {
		if val.Kind != yaml.ScalarNode || val.Value == "" {
			return "", fmt.Errorf("%s takes a value", key)
		}
		return val.Value, nil
	}
	var err error
	switch key {
	case "navigate":
		s.Type = StepNavigate
		s.URL, err = str()
	case "click":
		s.Type = StepClick
		var sel string
		sel, err = str()
		s.Selectors = [][]string{{sel}}
	case "fill":
		var f struct {
			Selector string `yaml:"selector"`
			Value    string `yaml:"value"`
		}
		if err := val.Decode(&f); err != nil || f.Selector == "" {
			return errors.New("fill takes {selector, value}")
		}
		s.Type, s.Selectors, s.Value = StepChange, [][]string{{f.Selector}}, f.Value
	case "press":
		s.Type = StepKeyDown
		s.Key, err = str()
	case "wait":
		s.Type = StepWaitForElement
		var sel string
		sel, err = str()
		s.Selectors = [][]string{{sel}}
	case "until":
		s.Type = StepWaitForExpression
		s.Expression, err = str()
	default:
		return fmt.Errorf("unknown step %q (navigate, click, fill, press, wait, or until)", key)
	}
	if err != nil {
		return err
	}
	return s.validate()
}

func (s ScriptStep) validate() error {
	switch s.Type {
	case StepNavigate:
		if s.URL == "" {
			return errors.New("navigate needs a url")
		}
	case StepClick, StepDoubleClick, StepChange, StepWaitForElement:
		if len(s.Selectors) == 0 {
			return fmt.Errorf("%s needs selectors", s.Type)
		}
	case StepKeyDown:
		if s.Key == "" {
			return errors.New("keyDown needs a key")
		}
	case StepWaitForExpression:
		if s.Expression == "" {
			return errors.New("waitForExpression needs an expression")
		}
	default:
		return fmt.Errorf("yawast doesn't replay %q steps", s.Type)
	}
	return nil
}

// scriptVar is a reference to the account's values in a step.
var scriptVar = regexp.MustCompile(`\$\{([a-z]+)\}`)

// load reads the recording (once), and checks the steps' references.
func (s *Script) load() error {
	switch {
	case s.Recording != "" && len(s.Steps) > 0:
		return errors.New("give recording or steps, not both")
	case s.Recording == "" && len(s.Steps) == 0:
		return errors.New("give recording (a Chrome DevTools Recorder export) or steps")
	case s.Recording != "" && s.loaded == nil:
		b, err := os.ReadFile(s.Recording)
		if err != nil {
			return fmt.Errorf("reading the recording: %w", err)
		}
		if s.loaded, err = ParseRecording(b); err != nil {
			return fmt.Errorf("%s: %w", s.Recording, err)
		}
	case s.loaded == nil:
		s.loaded = s.Steps
	}
	for i, st := range s.loaded {
		for _, m := range scriptVar.FindAllStringSubmatch(st.Value+" "+st.URL, -1) {
			switch m[1] {
			case "user":
				if s.User == "" {
					return fmt.Errorf("step %d uses ${user}; give user", i+1)
				}
			case "password":
				if !s.Password.IsSet() {
					return fmt.Errorf("step %d uses ${password}; give password", i+1)
				}
			case "totp":
				if s.TOTP == nil {
					return fmt.Errorf("step %d uses ${totp}; give totp", i+1)
				}
			default:
				return fmt.Errorf("step %d uses ${%s}; a step may use ${user}, ${password}, and ${totp}", i+1, m[1])
			}
		}
	}
	return nil
}

// FirstURL returns the URL the script starts at, if its first step
// navigates.
func (s *Script) FirstURL() string {
	if len(s.loaded) > 0 && s.loaded[0].Type == StepNavigate {
		return s.loaded[0].URL
	}
	return ""
}

// Expand fills a step value's references from the account: ${user},
// ${password}, and ${totp} (asked of totp when the step runs).
func (s *Script) Expand(v string, totp func() (string, error)) (string, error) {
	var failed error
	out := scriptVar.ReplaceAllStringFunc(v, func(m string) string {
		switch strings.Trim(m, "${}") {
		case "user":
			return s.User
		case "password":
			return s.Password.Value()
		case "totp":
			c, err := totp()
			if err != nil {
				failed = err
			}
			return c
		}
		return m
	})
	return out, failed
}
