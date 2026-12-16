package dnscheck

import (
	"testing"

	"github.com/adcaudill/yawast2/internal/dnsx/dnsxtest"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func TestNameServers(t *testing.T) {
	for _, c := range []struct {
		name    string
		records []string
		want    string
	}{
		{"one", []string{"one.test. 300 IN NS ns1.one.test.", "ns1.one.test. 300 IN A 192.0.2.1"}, ruleNSSingle},
		{"one subnet", []string{"same.test. 300 IN NS ns1.same.test.", "same.test. 300 IN NS ns2.same.test.",
			"ns1.same.test. 300 IN A 192.0.2.1", "ns2.same.test. 300 IN A 192.0.2.200"}, ruleNSSameNetwork},
		{"two networks", []string{"apart.test. 300 IN NS ns1.apart.test.", "apart.test. 300 IN NS ns2.apart.test.",
			"ns1.apart.test. 300 IN A 192.0.2.1", "ns2.apart.test. 300 IN A 198.51.100.1"}, ""},
		{"one IPv6 /48", []string{"six.test. 300 IN NS ns1.six.test.", "six.test. 300 IN NS ns2.six.test.",
			"ns1.six.test. 300 IN AAAA 2001:db8:1::1", "ns2.six.test. 300 IN AAAA 2001:db8:1:ff::1"}, ruleNSSameNetwork},
		{"a second address elsewhere", []string{"mixed.test. 300 IN NS ns1.mixed.test.", "mixed.test. 300 IN NS ns2.mixed.test.",
			"ns1.mixed.test. 300 IN A 192.0.2.1", "ns2.mixed.test. 300 IN A 192.0.2.2", "ns2.mixed.test. 300 IN AAAA 2001:db8:9::1"}, ""},
	} {
		srv := dnsxtest.Start(t, c.records...)
		host := map[string]string{"one": "one.test", "one subnet": "same.test", "two networks": "apart.test",
			"one IPv6 /48": "six.test", "a second address elsewhere": "mixed.test"}[c.name]
		rep := enginetest.RunWith(t, "https://www."+host+"/", engine.Passive, engine.Settings{DNS: srv.Client()}, NameServers{})
		got := enginetest.RuleIDs(rep)
		switch {
		case c.want == "" && len(got) != 0:
			t.Errorf("%s: %v", c.name, got)
		case c.want != "" && (len(got) != 1 || got[0] != c.want):
			t.Errorf("%s: %v, want %s", c.name, got, c.want)
		}
	}
}
