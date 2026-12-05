package cli

import (
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/adcaudill/yawast2/internal/engine"
)

func newDNSCmd(g *globalOpts) *cobra.Command {
	o := &scanOpts{maxPages: engine.DefaultMaxPages, timeDelay: 3 * time.Second,
		versionData: "embedded", asnData: "embedded", retireData: "embedded"}
	cmd := &cobra.Command{
		Use:   "dns <domain>",
		Short: "Check a domain's DNS (records, CAA, DNSSEC, mail transport security)",
		Long: "Runs only the DNS checks against a domain, without scanning a website: its addresses (with reverse\n" +
			"DNS and network owner), TXT, MX, NS, and HTTPS records, CAA, DNSSEC, and mail transport security\n" +
			"(MTA-STS, TLS-RPT, DANE on the MX hosts). SRV and subdomain enumeration are opt-in.",
		Example: `  yawast dns example.com
  yawast dns example.com --enable dns.srv,dns.subdomains --dns-server 9.9.9.9
  yawast dns example.com --format json -o dns.json`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target, err := parseDomain(args[0])
			if err != nil {
				return usageErr(err)
			}
			return runScan(cmd, g, o, target, &tlsMode{keep: dnsCheck})
		},
	}
	commonFlags(cmd.Flags(), o)
	return cmd
}

// parseDomain accepts a domain name (or a URL, whose host is used).
func parseDomain(raw string) (*url.URL, error) {
	host := strings.TrimSpace(raw)
	if strings.Contains(host, "://") {
		u, err := url.Parse(host)
		if err != nil {
			return nil, fmt.Errorf("invalid domain %q", raw)
		}
		host = u.Hostname()
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || strings.ContainsAny(host, "/:@ ") || net.ParseIP(host) != nil || !strings.Contains(host, ".") {
		return nil, fmt.Errorf("invalid domain %q: give a domain name, such as example.com", raw)
	}
	// The DNS checks read the host name from the target URL.
	return &url.URL{Scheme: "https", Host: host, Path: "/"}, nil
}

// dnsCheck keeps the DNS checks, without the TLS checks that also read DNS
// (tls.dane needs a TLS connection to compare with).
func dnsCheck(m engine.Meta) bool {
	return slices.Contains(m.Tags, "dns") && !strings.HasPrefix(m.ID, "tls.")
}
