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
	"github.com/adcaudill/yawast2/internal/starttls"
)

type tlsOpts struct {
	scanOpts
	startTLS, mailDomain string
}

func newTLSCmd(g *globalOpts) *cobra.Command {
	o := &tlsOpts{scanOpts: scanOpts{maxPages: engine.DefaultMaxPages, timeDelay: 3 * time.Second,
		versionData: "embedded", asnData: "embedded", retireData: "embedded"}}
	cmd := &cobra.Command{
		Use:   "tls <host:port>",
		Short: "Check the TLS configuration of any TLS service",
		Long: "Runs the TLS checks (certificates, protocols, cipher suites, features, and vulnerabilities) against\n" +
			"a TLS service other than an HTTPS site: direct TLS on any port (IMAPS, SMTPS, LDAPS, and others),\n" +
			"or a plaintext protocol upgraded with --starttls. For SMTP, the mail domain's transport security\n" +
			"(MTA-STS, TLS-RPT, DANE) is checked too.",
		Example: `  yawast tls mail.example.com:993
  yawast tls mx1.example.com --starttls smtp
  yawast tls mx1.example.com:25 --starttls smtp --mail-domain example.com
  yawast tls db.example.com --starttls postgres --format json`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target, err := parseTLSTarget(args[0], o.startTLS)
			if err != nil {
				return usageErr(err)
			}
			return runScan(cmd, g, &o.scanOpts, target, &tlsMode{startTLS: o.startTLS, mailDomain: o.mailDomain})
		},
	}
	f := cmd.Flags()
	commonFlags(f, &o.scanOpts)
	f.StringVar(&o.startTLS, "starttls", "", "upgrade to TLS in-band with this protocol: "+strings.Join(starttls.Names(), ", "))
	f.StringVar(&o.mailDomain, "mail-domain", "",
		"email domain for the mail transport checks (default: the host's registrable domain)")
	return cmd
}

// parseTLSTarget parses host:port into a target URL: tls://host:port for
// direct TLS, or proto://host:port with STARTTLS (the port defaulting to the
// protocol's).
func parseTLSTarget(raw, proto string) (*url.URL, error) {
	if strings.Contains(raw, "://") {
		return nil, fmt.Errorf("invalid target %q: give host:port, not a URL", raw)
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		if proto == "" {
			return nil, fmt.Errorf("invalid target %q: give host:port (the port is required without --starttls)", raw)
		}
		host, port = strings.Trim(raw, "[]"), starttls.Protocols[proto]
	}
	scheme := "tls"
	if proto != "" {
		if _, ok := starttls.Protocols[proto]; !ok {
			return nil, fmt.Errorf("unknown --starttls protocol %q: use one of %s", proto, strings.Join(starttls.Names(), ", "))
		}
		scheme = proto
	}
	if host == "" || port == "" {
		return nil, fmt.Errorf("invalid target %q", raw)
	}
	return &url.URL{Scheme: scheme, Host: net.JoinHostPort(host, port)}, nil
}

// tlsChecks keeps the checks yawast tls runs: TLS and mail transport checks,
// without those that test the HTTP side.
func tlsChecks(checks []engine.Check) []engine.Check {
	return slices.DeleteFunc(checks, func(c engine.Check) bool { return !tlsCheck(c.Meta()) })
}

func tlsCheck(m engine.Meta) bool {
	return (slices.Contains(m.Tags, "tls") || slices.Contains(m.Tags, "mail")) && !slices.Contains(m.Tags, "http")
}
