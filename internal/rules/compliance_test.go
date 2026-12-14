package rules

import (
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

func TestPCIScheme(t *testing.T) {
	c, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	s, ok := c.Scheme("pci-dss")
	if !ok || s.Version == "" || !slices.Contains(c.Schemes(), "pci-dss") {
		t.Fatalf("pci-dss: %v %+v", ok, s)
	}
	for id, want := range map[string]string{
		"tls.cert.expired": "4.2.1", "inject.sqli": "6.2.4", "http.content.card-number": "3.4.1",
		"software.unsupported": "6.3.3", "auth.lockout.missing": "8.3.4",
	} {
		r, ok := c.Get(id)
		if !ok || !slices.Contains(r.Compliance["pci-dss"], want) {
			t.Errorf("%s: compliance %v, want pci-dss %s", id, r.Compliance, want)
		}
	}
	// Not every TLS rule is a PCI DSS violation.
	if r, _ := c.Get("tls.protocol.no-tls13"); len(r.Compliance["pci-dss"]) != 0 {
		t.Errorf("tls.protocol.no-tls13 mapped: %v", r.Compliance)
	}
	for _, req := range s.Requirements {
		if req.Testable != (len(req.RuleIDs) > 0) {
			t.Errorf("%s: testable %v with %d rules", req.ID, req.Testable, len(req.RuleIDs))
		}
	}
}

func TestSchemeValidation(t *testing.T) {
	base := "rules:\n  - {id: a.one, name: One, severity: low, description: d}\n"
	for name, scheme := range map[string]string{
		"pattern matches nothing": "scheme: x\nname: X\nrequirements:\n  - {id: '1', title: t, testable: true, rules: [b.*]}\n",
		"testable without rules":  "scheme: x\nname: X\nrequirements:\n  - {id: '1', title: t, testable: true}\n",
		"untestable with rules":   "scheme: x\nname: X\nrequirements:\n  - {id: '1', title: t, rules: [a.one]}\n",
		"duplicate requirement":   "scheme: x\nname: X\nrequirements:\n  - {id: '1', title: t}\n  - {id: '1', title: u}\n",
	} {
		_, err := Load(fstest.MapFS{
			"catalog/a.yaml":            {Data: []byte(base)},
			"catalog/compliance/x.yaml": {Data: []byte(scheme)},
		})
		if err == nil || !strings.Contains(err.Error(), "compliance/x.yaml") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
