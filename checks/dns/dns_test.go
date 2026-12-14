package dnscheck

import (
	"fmt"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/adcaudill/yawast2/internal/asn"
	"github.com/adcaudill/yawast2/internal/dnsx/dnsxtest"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

var zone = []string{
	"www.example.com. 300 IN CNAME example.com.",
	"example.com. 300 IN A 203.0.113.10",
	"example.com. 300 IN AAAA 2001:db8::10",
	"10.113.0.203.in-addr.arpa. 300 IN PTR web1.example.net.",
	`example.com. 300 IN TXT "v=spf1 mx -all"`,
	`www.example.com. 300 IN HTTPS 1 . alpn="h3,h2" ech="AEX+DQBBpQAgACB/Zm5vdGFrZXlmb3JlY2h0ZXN0cy4uLi4uLi4uLi4AAAAAAAAAAAAAAAAAAAAAAAAAAA=="`,
	"example.com. 300 IN MX 10 mail.example.com.",
	"mail.example.com. 300 IN A 203.0.113.25",
	"example.com. 300 IN NS ns1.example.com.",
	"ns1.example.com. 300 IN A 203.0.113.53",
	`example.com. 300 IN CAA 0 issue "letsencrypt.org"`,
	"example.com. 300 IN DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==",
	"_sip._tcp.example.com. 300 IN SRV 10 5 5060 sip.example.com.",
	"sip.example.com. 300 IN A 203.0.113.60",
	"*.wild.org. 300 IN A 198.51.100.1",
	"wild.org. 300 IN A 198.51.100.1",
	"www.wild.org. 300 IN A 198.51.100.1",
	"mail.wild.org. 300 IN A 198.51.100.2",
	"plain.org. 300 IN A 198.51.100.9",
	"*.gone.org. 300 IN CNAME deleted-app.cloud.invalid.",
	"gone.org. 300 IN A 198.51.100.10",
	"shop.gone.org. 300 IN CNAME old-shop.cloud.invalid.",
	"plain.org. 300 IN MX 0 .",
}

func settings(t *testing.T) (engine.Settings, *dnsxtest.Server) {
	t.Helper()
	srv := dnsxtest.Start(t, zone...)
	compact, err := asn.Build(strings.NewReader("203.0.113.0\t203.0.113.255\t64500\tZZ\tEXAMPLE-NET - Example Networks\n"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := asn.Decode(compact, "test")
	if err != nil {
		t.Fatal(err)
	}
	return engine.Settings{DNS: srv.Client(), ASN: db}, srv
}

func obs(rep *finding.Report) map[string]finding.Observation {
	out := map[string]finding.Observation{}
	for _, o := range rep.Observations {
		out[o.Kind+" "+o.Subject+" "+o.Value] = o
	}
	return out
}

func TestRecords(t *testing.T) {
	s, _ := settings(t)
	rep := enginetest.RunWith(t, "https://www.example.com/", engine.Passive, s, Records{})
	got := obs(rep)
	a := got["dns.address www.example.com 203.0.113.10"]
	if a.Data["ptr"] != "web1.example.net" || a.Data["asn"] != "AS64500" || a.Data["as_name"] != "EXAMPLE-NET - Example Networks" {
		t.Errorf("address: %+v", a)
	}
	if _, ok := got["dns.address www.example.com 2001:db8::10"]; !ok {
		t.Error("IPv6 address missing")
	}
	for key, want := range map[string]string{
		"dns.record www.example.com CNAME": "example.com",
		"dns.record example.com TXT":       "v=spf1 mx -all",
		"dns.record www.example.com HTTPS": `1 . alpn="h3,h2" ech=(configuration)`,
		"dns.record example.com MX":        "10 mail.example.com (203.0.113.25; AS64500 EXAMPLE-NET - Example Networks (ZZ))",
		"dns.record example.com NS":        "ns1.example.com (203.0.113.53; AS64500 EXAMPLE-NET - Example Networks (ZZ))",
	} {
		if o, ok := got[key]; !ok || strings.Join(o.Items, "|") != want {
			t.Errorf("%s: %+v", key, o)
		}
	}
	if h := got["dns.record www.example.com HTTPS"]; h.Data["ech"] != "true" || h.Data["alpn"] != "h3,h2" {
		t.Errorf("HTTPS record: %+v", h)
	}
	if len(rep.DataSources) != 1 || rep.DataSources[0].Name != "ip2asn" {
		t.Errorf("data sources: %+v", rep.DataSources)
	}
}

func TestCAAAndDNSSEC(t *testing.T) {
	s, _ := settings(t)
	rep := enginetest.RunWith(t, "https://www.example.com/", engine.Passive, s, CAA{}, DNSSEC{})
	if len(rep.Findings) != 0 {
		t.Errorf("findings: %v", enginetest.RuleIDs(rep))
	}
	got := obs(rep)
	if o := got["dns.record www.example.com CAA"]; strings.Join(o.Items, "|") != `0 issue "letsencrypt.org"` {
		t.Errorf("CAA (through the CNAME): %+v", got)
	}
	if o := got["dns.record example.com DNSKEY"]; strings.Join(o.Items, "|") != "KSK flags=257 algorithm=ECDSAP256SHA256 bits=256" {
		t.Errorf("DNSKEY: %+v", o)
	}

	// A domain with neither, and a null MX.
	if o := obs(enginetest.RunWith(t, "https://plain.org/", engine.Passive, s, Records{}))["dns.record plain.org MX"]; strings.Join(o.Items, "|") != "0 . (null MX: the domain accepts no mail)" {
		t.Errorf("null MX: %+v", o)
	}
	rep = enginetest.RunWith(t, "https://plain.org/", engine.Passive, s, CAA{}, DNSSEC{})
	ids := fmt.Sprint(enginetest.RuleIDs(rep))
	if !strings.Contains(ids, ruleCAAMissing) || !strings.Contains(ids, ruleDNSSECMissing) {
		t.Errorf("findings: %s", ids)
	}
	if f := enginetest.Find(rep, ruleCAAMissing); len(f) != 1 || f[0].Evidence.Data["checked"] != "plain.org, org" {
		t.Errorf("CAA finding: %+v", f)
	}
}

func TestIPTargetsAreSkipped(t *testing.T) {
	s, srv := settings(t)
	rep := enginetest.RunWith(t, "http://127.0.0.1/", engine.Passive, s, Records{}, CAA{}, DNSSEC{})
	if len(rep.Findings)+len(rep.Observations) != 0 || srv.Queries.Load() != 0 {
		t.Errorf("IP target: %d results, %d queries", len(rep.Findings)+len(rep.Observations), srv.Queries.Load())
	}
}

func TestEnumeration(t *testing.T) {
	s, _ := settings(t)
	rep := enginetest.RunWith(t, "https://example.com/", engine.Safe, s, SRV{})
	if o := obs(rep)["dns.record _sip._tcp.example.com SRV"]; strings.Join(o.Items, "|") !=
		"10 5 5060 sip.example.com (203.0.113.60; AS64500 EXAMPLE-NET - Example Networks (ZZ))" {
		t.Errorf("SRV: %+v", rep.Observations)
	}

	rep = enginetest.RunWith(t, "https://example.com/", engine.Safe, s, Subdomains{})
	got := obs(rep)
	if o, ok := got["dns.subdomain mail.example.com "]; !ok || strings.Join(o.Items, ",") != "203.0.113.25" {
		t.Errorf("subdomains: %+v", rep.Observations)
	}
	if o := got["dns.subdomain www.example.com "]; o.Data["cname"] != "example.com" {
		t.Errorf("www (CNAME): %+v", o)
	}

	// Under a wildcard, only names that resolve elsewhere count.
	rep = enginetest.RunWith(t, "https://wild.org/", engine.Safe, s, Subdomains{})
	var subs []string
	for _, o := range rep.Observations {
		subs = append(subs, o.Subject)
	}
	if fmt.Sprint(subs) != "[mail.wild.org]" {
		t.Errorf("wildcard domain: %v", subs)
	}
	if n := rep.Checks[0].Notes; len(n) != 1 || !strings.Contains(n[0], "wildcard") {
		t.Errorf("notes: %v", n)
	}

	// A wildcard CNAME to a deleted resource: every name gets the CNAME and
	// resolves to nothing; only a name with a CNAME of its own counts.
	rep = enginetest.RunWith(t, "https://gone.org/", engine.Safe, s, Subdomains{})
	subs = nil
	for _, o := range rep.Observations {
		subs = append(subs, o.Subject+"="+o.Data["cname"])
	}
	if fmt.Sprint(subs) != "[shop.gone.org=old-shop.cloud.invalid]" {
		t.Errorf("wildcard CNAME: %v", subs)
	}
}

// TestCAALookupFailure: a level of the tree that fails (SERVFAIL) makes CAs
// refuse to issue; missing CAA is noted, not reported.
func TestCAALookupFailure(t *testing.T) {
	s, srv := settings(t)
	srv.Fail("plain.org.", dns.TypeCAA)
	rep := enginetest.RunWith(t, "https://plain.org/", engine.Passive, s, CAA{})
	if len(rep.Findings) != 0 {
		t.Errorf("findings: %v", enginetest.RuleIDs(rep))
	}
	if n := rep.Checks[0].Notes; len(n) != 1 || !strings.Contains(n[0], "plain.org failed") {
		t.Errorf("notes: %v", n)
	}
}

func TestDNSKEYBits(t *testing.T) {
	k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: "x.test.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET}, Flags: 257, Protocol: 3, Algorithm: dns.RSASHA256}
	if _, err := k.Generate(1024); err != nil {
		t.Fatal(err)
	}
	if b := keyBits(k); b != 1024 {
		t.Errorf("RSA key: %d bits", b)
	}
}

// TestRecordsECH: an HTTPS site whose host publishes no ECH configuration
// is reported; one that does, and a plain-HTTP site, aren't.
func TestRecordsECH(t *testing.T) {
	s, _ := settings(t)
	for _, c := range []struct {
		target string
		want   int
	}{{"https://www.example.com/", 0}, {"https://plain.org/", 1}, {"http://plain.org/", 0}} {
		rep := enginetest.RunWith(t, c.target, engine.Passive, s, Records{})
		if fs := enginetest.Find(rep, ruleNoECH); len(fs) != c.want {
			t.Errorf("%s: %+v", c.target, fs)
		}
	}
}
