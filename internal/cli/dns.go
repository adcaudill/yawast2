package cli

import (
	"github.com/spf13/cobra"

	"github.com/adcaudill/yawast2/internal/scan"
)

func newDNSCmd(g *globalOpts) *cobra.Command {
	o := &selectionOpts{}
	cmd := &cobra.Command{
		Use:   "dns <domain>",
		Short: "Check a domain's DNS (records, CAA, DNSSEC, mail transport security)",
		Long: "Runs only the DNS checks against a domain, without scanning a website: its addresses (with reverse\n" +
			"DNS and network owner), TXT, MX, NS, and HTTPS records, CAA, DNSSEC, and mail transport security\n" +
			"(MTA-STS, TLS-RPT, DANE on the MX hosts). SRV and subdomain enumeration are opt-in.",
		Example: `  yawast dns example.com
  yawast dns example.com --enable dns.srv,dns.subdomains --dns-server 9.9.9.9
  yawast dns example.com --format json -o dns.json`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(cmd, g, o, scan.DNS, args)
		},
	}
	addScanFlags(cmd.Flags(), o, scan.DNS)
	return cmd
}
