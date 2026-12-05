package cli

import (
	"github.com/spf13/cobra"

	"github.com/adcaudill/yawast2/internal/scan"
)

func newMailCmd(g *globalOpts) *cobra.Command {
	o := &selectionOpts{}
	cmd := &cobra.Command{
		Use:   "mail <domain>",
		Short: "Check a domain's mail security (MX, SPF, DMARC, DKIM, MTA-STS, DANE, and its mail servers)",
		Long: "Checks the security of a domain's mail configuration: its MX records; SPF, DMARC, and DKIM, which\n" +
			"protect against spoofing; MTA-STS, DANE, and TLS-RPT, which protect mail in transit; and, on each\n" +
			"MX host, its SMTP service and TLS configuration. Mail client endpoints (submission, IMAP, POP3)\n" +
			"published for the domain are checked too.",
		Example: `  yawast mail example.com
  yawast mail example.com --dkim-selector s2024 --format json
  yawast mail example.com --level intrusive --enable mail.open-relay`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(cmd, g, o, scan.Mail, args)
		},
	}
	addScanFlags(cmd.Flags(), o, scan.Mail)
	return cmd
}
