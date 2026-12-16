package tlscheck

import (
	"context"
	"errors"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/starttls"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const ruleSTARTTLSInjection = "tls.starttls.injection"

func init() { engine.Register(STARTTLSInjection{}) }

// STARTTLSInjection checks a STARTTLS service for command injection
// (CVE-2011-0411 and its kin): a command sent with STARTTLS, in plain
// text, that the server runs after the TLS handshake. See
// starttls.Injection.
type STARTTLSInjection struct{}

func (STARTTLSInjection) Meta() engine.Meta {
	return engine.Meta{
		ID:   "tls.starttls-injection",
		Name: "STARTTLS command injection",
		Description: "Sends a harmless command in the same packet as STARTTLS and checks whether the server answers " +
			"it over TLS (CVE-2011-0411). SMTP, LMTP, IMAP, POP3, FTP, NNTP, and ManageSieve.",
		Phase:         engine.PhaseDiscovery,
		Intrusiveness: engine.Safe,
		Tags:          []string{"tls"},
		Rules:         []string{ruleSTARTTLSInjection},
	}
}

func (STARTTLSInjection) Run(ctx context.Context, env *engine.Env) error {
	proto := env.Settings.StartTLS
	if !starttls.Injectable(proto) {
		return nil
	}
	addr, serverName, ok := target(env)
	if !ok {
		return nil
	}
	conn, err := env.HTTP.DialDirect(ctx, addr)
	if err != nil {
		return nil // tls.config reports an unreachable server
	}
	defer func() { _ = conn.Close() }()
	host := serverName
	if host == "" {
		host = env.Target.Hostname()
	}
	res, err := starttls.Injection(ctx, conn, proto, host)
	switch {
	case errors.Is(err, starttls.ErrRateLimited):
		env.Note(rateLimitNote("the STARTTLS injection probe", err))
		return nil
	case errors.Is(err, starttls.ErrInjectionHandshake):
		env.Note("STARTTLS injection: the TLS handshake failed after a command was sent with STARTTLS (the server " +
			"may have answered it in plain text); the result is inconclusive")
		return nil
	case err != nil:
		return nil // STARTTLS not offered, or the exchange failed: the other checks report it
	}
	if res.Vulnerable {
		emit(env, finding.Finding{RuleID: ruleSTARTTLSInjection, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: siteURL(env, addr)},
			Evidence: finding.Evidence{Highlight: res.Reply, Data: map[string]string{
				"protocol": proto, "injected": res.Command, "reply_over_tls": res.Reply,
				"how": "the command was sent in plain text with STARTTLS, and the server answered it over TLS",
			}}})
	}
	return nil
}
