package cli

import (
	"github.com/spf13/cobra"

	"github.com/adcaudill/yawast2/internal/scan"
)

func newTLSCmd(g *globalOpts) *cobra.Command {
	o := &selectionOpts{}
	cmd := &cobra.Command{
		Use:   "tls <host:port>...",
		Short: "Check the TLS configuration of any TLS service",
		Long: "Runs the TLS checks (certificates, protocols, cipher suites, features, and vulnerabilities) against\n" +
			"a TLS service other than an HTTPS site: direct TLS on any port (IMAPS, SMTPS, LDAPS, and others),\n" +
			"or a plaintext protocol upgraded with --starttls. For SMTP, the mail domain's transport security\n" +
			"(MTA-STS, TLS-RPT, DANE) is checked too. Several targets, or a file of them (--targets), are\n" +
			"scanned one after another, with the same options.",
		Example: `  yawast tls mail.example.com:993
  yawast tls mx1.example.com --starttls smtp
  yawast tls mx1.example.com:25 --starttls smtp --mail-domain example.com
  yawast tls db.example.com --starttls postgres --format json
  yawast tls mx1.example.com mx2.example.com --starttls smtp
  yawast tls --targets servers.txt --format json --output-dir reports/`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(cmd, g, o, scan.TLS, args)
		},
	}
	addScanFlags(cmd.Flags(), o, scan.TLS)
	cmd.Flags().StringVar(&o.targetsFile, "targets", "", "read more targets from a file, one per line (# comments)")
	cmd.Flags().StringVar(&o.outDir, "output-dir", "", "write a report per target to this directory (needed for several targets in json, sarif, junit, html, or pdf)")
	return cmd
}
