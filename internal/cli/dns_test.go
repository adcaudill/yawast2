package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/scan"
)

func TestParseDomain(t *testing.T) {
	t.Parallel()
	for raw, want := range map[string]string{
		"example.com": "https://example.com/", "Example.COM.": "https://example.com/", "https://www.example.com/x": "https://www.example.com/",
	} {
		if u, err := scan.ParseTarget(scan.DNS, raw, ""); err != nil || u.String() != want {
			t.Errorf("%s: %v, %v", raw, u, err)
		}
	}
	for _, raw := range []string{"192.0.2.1", "localhost", "example.com:53", ""} {
		if _, err := scan.ParseTarget(scan.DNS, raw, ""); err == nil || !strings.Contains(err.Error(), "invalid domain") {
			t.Errorf("%q: %v", raw, err)
		}
	}
}

func TestDNSChecks(t *testing.T) {
	t.Parallel()
	var ids []string
	for _, c := range engine.Registered() {
		if scan.DNSCheck(c.Meta()) {
			ids = append(ids, c.Meta().ID)
		}
	}
	for _, want := range []string{"dns.records", "dns.caa", "dns.dnssec", "dns.srv", "dns.subdomains", "mail.transport"} {
		if !slices.Contains(ids, want) {
			t.Errorf("%s missing from %v", want, ids)
		}
	}
	for _, unwanted := range []string{"tls.dane", "recon.root", "discovery.crawl"} {
		if slices.Contains(ids, unwanted) {
			t.Errorf("%s should not run", unwanted)
		}
	}
}
