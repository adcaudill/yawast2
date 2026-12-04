//go:build integration

// Package integration runs full scans against xenon, a test application that
// simulates real vulnerabilities safely. Run with:
//
//	XENON_URL=http://127.0.0.1:5000 go test -tags integration ./test/integration/
package integration

import (
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	_ "github.com/adcaudill/yawast2/checks/all"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

type matcher struct {
	Rule      string `yaml:"rule"`
	Path      string `yaml:"path"`
	Method    string `yaml:"method"`
	Parameter string `yaml:"parameter"`
	Key       string `yaml:"key"`
}

func (m matcher) matches(f finding.Finding) bool {
	if m.Rule != f.RuleID {
		return false
	}
	if m.Path != "" {
		u, err := url.Parse(f.Location.URL)
		if err != nil || u.Path != m.Path {
			return false
		}
	}
	return (m.Method == "" || strings.EqualFold(m.Method, f.Location.Method)) &&
		(m.Parameter == "" || m.Parameter == f.Location.Parameter) &&
		(m.Key == "" || m.Key == f.Key)
}

func (m matcher) String() string {
	return fmt.Sprintf("%s %s %s param=%q key=%q", m.Rule, m.Method, m.Path, m.Parameter, m.Key)
}

type expectations struct {
	Expected []matcher           `yaml:"expected"`
	Allowed  []matcher           `yaml:"allowed"`
	Pending  []map[string]string `yaml:"pending"`
}

func TestXenon(t *testing.T) {
	target := os.Getenv("XENON_URL")
	if target == "" {
		t.Skip("XENON_URL not set")
	}
	data, err := os.ReadFile("testdata/xenon.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var exp expectations
	if err := yaml.Unmarshal(data, &exp); err != nil {
		t.Fatal(err)
	}

	rep := enginetest.Run(t, target, engine.Intrusive, engine.Registered()...)

	for _, m := range exp.Expected {
		found := false
		for _, f := range rep.Findings {
			if m.matches(f) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing expected finding: %s", m)
		}
	}

	for _, f := range rep.Findings {
		ok := false
		for _, m := range append(append([]matcher{}, exp.Expected...), exp.Allowed...) {
			if m.matches(f) {
				ok = true
				break
			}
		}
		if !ok {
			t.Errorf("unexpected finding (false positive?): %s %s %s param=%q key=%q",
				f.RuleID, f.Location.Method, f.Location.URL, f.Location.Parameter, f.Key)
		}
	}
	t.Logf("%d findings, %d requests; %d xenon scenarios pending detection",
		len(rep.Findings), rep.Stats.Requests, len(exp.Pending))
}
