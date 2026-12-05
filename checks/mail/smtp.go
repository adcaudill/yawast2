package mail

import (
	"context"
	"crypto/tls"
	"errors"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/starttls"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() {
	engine.Register(SMTP{})
	engine.Register(OpenRelay{})
}

const (
	ruleSMTPNoSTARTTLS = "mail.smtp.no-starttls"
	ruleSMTPTLSFailed  = "mail.smtp.starttls-failed"
	ruleSMTPAuthPlain  = "mail.smtp.auth-plaintext"
	ruleSMTPVRFY       = "mail.smtp.vrfy"
	ruleSMTPEXPN       = "mail.smtp.expn"
	ruleSMTPOpenRelay  = "mail.smtp.open-relay"
)

// SMTP inspects a mail server's SMTP service (yawast mail runs it on each MX
// host, yawast tls on --starttls smtp targets): its greeting and extensions,
// STARTTLS (missing, or failing), authentication offered before TLS, and
// VRFY and EXPN. It makes one connection.
type SMTP struct{}

func (SMTP) Meta() engine.Meta {
	return engine.Meta{
		ID:   "mail.smtp",
		Name: "SMTP service",
		Description: "Inspects a mail server's SMTP service: STARTTLS (missing or failing), authentication offered without " +
			"TLS, VRFY and EXPN, and its greeting and extensions.",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Safe,
		Tags:          []string{"mail", "smtp"},
		Rules:         []string{ruleSMTPNoSTARTTLS, ruleSMTPTLSFailed, ruleSMTPAuthPlain, ruleSMTPVRFY, ruleSMTPEXPN},
		Observes:      []string{"mail.smtp"},
	}
}

// software recognizes mail server software in greetings.
var software = regexp.MustCompile(`(?i)\b(Postfix|Exim(?: [\d.]+)?|Sendmail(?: [\d./]+)?|Microsoft ESMTP MAIL Service|` +
	`hMailServer(?: [\d.]+)?|MailEnable|Haraka|OpenSMTPD|Zimbra|qmail|Exchange|IceWarp|Kerio|MDaemon(?: [\d.]+)?|` +
	`CommuniGate Pro(?: [\d.]+)?|Courier|Axigen|Mimecast|Proofpoint|Barracuda)\b`)

// session opens an SMTP session to the target, noting why it could not.
func session(ctx context.Context, env *engine.Env) *starttls.SMTP {
	conn, err := env.HTTP.DialDirect(ctx, env.Target.Host)
	if err != nil {
		env.Note("could not connect to " + env.Target.Host + " (" + err.Error() + "); outbound port 25 is blocked on many " +
			"networks, including most cloud and residential ones")
		return nil
	}
	s, _, err := starttls.NewSMTP(conn)
	if err != nil {
		_ = conn.Close()
		if errors.Is(err, starttls.ErrRateLimited) {
			env.Note(env.Target.Host + " is limiting connections (" + err.Error() + "); try again later, or with a lower --rate")
		} else {
			env.Note(env.Target.Host + ": " + err.Error())
		}
		return nil
	}
	return s
}

func (SMTP) Run(ctx context.Context, env *engine.Env) error {
	if env.Target.Scheme != "smtp" {
		return nil
	}
	s := session(ctx, env)
	if s == nil {
		return nil
	}
	defer s.Close()
	host := env.Target.Hostname()
	loc := finding.Location{URL: env.Target.String()}
	emit := func(rule string, data map[string]string) {
		data["host"] = env.Target.Host
		env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain, Location: loc, Evidence: finding.Evidence{Data: data}})
	}
	obs := finding.Observation{Kind: "mail.smtp", Subject: env.Target.Host, Value: s.Greeting, Data: map[string]string{}}
	defer func() { env.Observe(obs) }()
	if m := software.FindString(s.Greeting); m != "" {
		obs.Data["software"] = m
	}

	rep, ext, err := s.Ehlo()
	if err != nil || rep.Code != "250" {
		env.Note(env.Target.Host + " did not accept EHLO: " + rep.Code + " " + rep.Text())
		return nil
	}
	obs.Items = ext
	if mechs, ok := starttls.Extension(ext, "AUTH"); ok {
		emit(ruleSMTPAuthPlain, map[string]string{"mechanisms": mechs})
	}
	if _, ok := starttls.Extension(ext, "STARTTLS"); !ok {
		obs.Data["starttls"] = "not offered"
		emit(ruleSMTPNoSTARTTLS, map[string]string{"extensions": strings.Join(ext, ", ")})
		vrfyExpn(s, emit)
		return nil
	}
	// As sending servers do: any certificate (validation is MTA-STS's and
	// DANE's job, checked separately).
	st, _, err := s.StartTLS(ctx, &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}) //nolint:gosec // senders do not validate; the TLS checks examine the certificate
	if err != nil {
		obs.Data["starttls"] = "failed"
		emit(ruleSMTPTLSFailed, map[string]string{"error": err.Error()})
		return nil
	}
	obs.Data["starttls"] = "ok"
	obs.Data["tls"] = tls.VersionName(st.Version) + " " + tls.CipherSuiteName(st.CipherSuite)
	if _, ext2, err := s.Ehlo(); err == nil {
		if mechs, ok := starttls.Extension(ext2, "AUTH"); ok {
			obs.Data["auth_after_tls"] = mechs
		}
	}
	vrfyExpn(s, emit)
	return nil
}

// vrfyExpn checks whether VRFY and EXPN disclose addresses, asking about
// postmaster, which every domain must have.
func vrfyExpn(s *starttls.SMTP, emit func(string, map[string]string)) {
	if rep, err := s.Cmd("VRFY postmaster"); err == nil && (rep.Code == "250" || rep.Code == "251") {
		emit(ruleSMTPVRFY, map[string]string{"reply": rep.Code + " " + rep.Text()})
	}
	if rep, err := s.Cmd("EXPN postmaster"); err == nil && rep.Code == "250" {
		emit(ruleSMTPEXPN, map[string]string{"reply": rep.Code + " " + rep.Text()})
	}
}

// OpenRelay tests whether a mail server relays mail for anyone: it offers
// mail from a sender on a reserved example domain (and from the domain's
// postmaster) to a recipient on another reserved domain, and stops at the
// recipient's acceptance. It never sends a message (no DATA), and resets
// the transaction.
type OpenRelay struct{}

func (OpenRelay) Meta() engine.Meta {
	return engine.Meta{
		ID:   "mail.open-relay",
		Name: "Open mail relay",
		Description: "Tests whether a mail server accepts mail for other domains from anyone, stopping before any message " +
			"is sent (reserved example domains; no DATA).",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Intrusive,
		OptIn:         true,
		Tags:          []string{"mail", "smtp"},
		Rules:         []string{ruleSMTPOpenRelay},
	}
}

const relayRecipient = "yawast-relay-test@example.org"

func (OpenRelay) Run(ctx context.Context, env *engine.Env) error {
	if env.Target.Scheme != "smtp" {
		return nil
	}
	s := session(ctx, env)
	if s == nil {
		return nil
	}
	defer s.Close()
	rep, ext, err := s.Ehlo()
	if err != nil || rep.Code != "250" {
		return nil
	}
	if _, ok := starttls.Extension(ext, "STARTTLS"); ok {
		cfg := &tls.Config{ServerName: env.Target.Hostname(), InsecureSkipVerify: true, MinVersion: tls.VersionTLS10} //nolint:gosec // as senders do
		if _, _, err := s.StartTLS(ctx, cfg); err != nil {
			return nil
		}
		if rep, _, err := s.Ehlo(); err != nil || rep.Code != "250" {
			return nil
		}
	}
	senders := []string{"yawast-relay-test@example.net"}
	if d := env.Settings.MailDomain; d != "" {
		senders = append(senders, "postmaster@"+d) // relays that trust their own domain's senders
	}
	for _, from := range senders {
		if rep, err := s.Cmd("MAIL FROM:<" + from + ">"); err != nil || rep.Code != "250" {
			_, _ = s.Cmd("RSET")
			continue
		}
		rep, err := s.Cmd("RCPT TO:<" + relayRecipient + ">")
		_, _ = s.Cmd("RSET")
		if err == nil && (rep.Code == "250" || rep.Code == "251") {
			env.Emit(finding.Finding{RuleID: ruleSMTPOpenRelay, Confidence: finding.ConfidenceFirm,
				Location: finding.Location{URL: env.Target.String()},
				Evidence: finding.Evidence{Data: map[string]string{"host": env.Target.Host, "mail_from": from,
					"rcpt_to": relayRecipient, "reply": rep.Code + " " + rep.Text()}}})
			return nil
		}
	}
	return nil
}
