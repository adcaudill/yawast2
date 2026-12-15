package tlscheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/adcaudill/yawast2/internal/dnsx"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/truststore"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(ECH{}) }

const ruleECHRejected = "tls.ech.rejected"

// ECH tries Encrypted Client Hello with the configuration the host
// publishes in its HTTPS record (RFC 9460, draft-ietf-tls-esni): a
// handshake whose inner ClientHello, with the real server name, the server
// decrypts and accepts is an observation; one it rejects (an outdated or
// wrong configuration) is a finding, since clients then fall back to
// showing the name, or fail. Hosts that publish no configuration are left
// to dns.records (dns.ech.missing).
type ECH struct{}

func (ECH) Meta() engine.Meta {
	return engine.Meta{
		ID:   "tls.ech",
		Name: "Encrypted Client Hello",
		Description: "Connects with the Encrypted Client Hello configuration the host's HTTPS record publishes, and " +
			"reports whether the server accepts it.",
		Phase:         engine.PhaseDiscovery,
		Intrusiveness: engine.Safe,
		Tags:          []string{"tls"},
		Rules:         []string{ruleECHRejected},
		Observes:      []string{"tls.ech"},
	}
}

// echConfig reads the ECH configuration list from host's HTTPS records.
func echConfig(ctx context.Context, c *dnsx.Client, host string) []byte {
	rrs, err := c.Records(ctx, host, dns.TypeHTTPS)
	if err != nil {
		return nil
	}
	for _, rr := range rrs {
		if h, ok := rr.(*dns.HTTPS); ok {
			for _, kv := range h.Value {
				if e, ok := kv.(*dns.SVCBECHConfig); ok && len(e.ECH) > 0 {
					return e.ECH
				}
			}
		}
	}
	return nil
}

func (ECH) Run(ctx context.Context, env *engine.Env) error {
	if !strings.EqualFold(env.Target.Scheme, "https") {
		return nil
	}
	host := env.Target.Hostname()
	if net.ParseIP(host) != nil {
		return nil
	}
	c := env.Settings.DNS
	if c == nil {
		c = dnsx.New(nil)
	}
	cfg := echConfig(ctx, c, host)
	if cfg == nil {
		return nil
	}
	port := env.Target.Port()
	if port == "" {
		port = "443"
	}
	var roots *x509.CertPool
	if m, err := truststore.Mozilla(); err == nil {
		roots = m.Pool
	}
	res := echHandshake(ctx, env.HTTP.TLSHandshake, net.JoinHostPort(host, port), host, cfg, roots)
	return reportECH(env, host, res)
}

// echResult is what a handshake with an ECH configuration showed.
type echResult struct {
	accepted bool
	rejected bool
	retry    bool // the server sent configurations to retry with
	err      error
}

// handshaker completes a TLS handshake with addr (env.HTTP.TLSHandshake).
type handshaker func(ctx context.Context, addr string, cfg *tls.Config) (*tls.ConnectionState, error)

// echHandshake connects to addr and offers ECH with cfg for host,
// verifying the server's certificate against roots.
func echHandshake(ctx context.Context, hs handshaker, addr, host string, cfg []byte, roots *x509.CertPool) echResult {
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	state, err := hs(dctx, addr, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS13, EncryptedClientHelloConfigList: cfg, RootCAs: roots})
	var rej *tls.ECHRejectionError
	switch {
	case errors.As(err, &rej):
		return echResult{rejected: true, retry: len(rej.RetryConfigList) > 0, err: err}
	case err != nil:
		return echResult{err: err}
	}
	return echResult{accepted: state.ECHAccepted}
}

func reportECH(env *engine.Env, host string, r echResult) error {
	switch {
	case r.accepted:
		env.Observe(finding.Observation{Kind: "tls.ech", Subject: host, Value: "accepted",
			Data: map[string]string{"how": "the server accepted the Encrypted Client Hello configuration its HTTPS record publishes"}})
	case r.rejected:
		how := "the server rejected the Encrypted Client Hello configuration its HTTPS record publishes"
		if r.retry {
			how += ", and sent others to retry with (the published one is out of date)"
		} else {
			how += ", and sent none to retry with (ECH is off on the server)"
		}
		emit(env, finding.Finding{RuleID: ruleECHRejected, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: env.Target.String()}, Key: host,
			Evidence: finding.Evidence{Data: map[string]string{"host": host, "retry_configs": boolString(r.retry), "how": how}}})
	case r.err != nil:
		env.Note("Encrypted Client Hello not tested: " + r.err.Error())
	default:
		env.Observe(finding.Observation{Kind: "tls.ech", Subject: host, Value: "not used",
			Data: map[string]string{"how": "the handshake completed without the server using Encrypted Client Hello"}})
	}
	return nil
}

func boolString(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
