package mail

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/mailx"
	"github.com/adcaudill/yawast2/internal/starttls"
	"github.com/adcaudill/yawast2/internal/tlsx"
	"github.com/adcaudill/yawast2/internal/truststore"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Clients{}) }

const (
	ruleClientNoTLS     = "mail.client.no-tls"
	ruleClientPlainAuth = "mail.client.plaintext-auth"
	ruleClientTLSFailed = "mail.client.tls-failed"
	ruleClientCert      = "mail.client.cert-invalid"
	ruleClientAutoPlain = "mail.client.autoconfig-plain"
)

// maxEndpoints caps the endpoints tested.
const maxEndpoints = 12

// endpoint is a mail client service.
type endpoint struct {
	proto    string // smtp (submission), imap, pop3
	host     string
	port     string
	implicit bool   // TLS from the start (465, 993, 995)
	source   string // srv, autoconfig, or guessed
}

func (e endpoint) addr() string { return net.JoinHostPort(e.host, e.port) }

// srvServices are the RFC 6186 and RFC 8314 SRV names.
var srvServices = []struct {
	name, proto string
	implicit    bool
}{
	{"_submissions._tcp", "smtp", true}, {"_submission._tcp", "smtp", false},
	{"_imaps._tcp", "imap", true}, {"_imap._tcp", "imap", false},
	{"_pop3s._tcp", "pop3", true}, {"_pop3._tcp", "pop3", false},
}

// guesses are the usual client host names and ports, tried only when the
// domain publishes no SRV records or autoconfiguration.
var (
	guessHosts = []string{"mail", "imap", "smtp", "pop"}
	guessPorts = []endpoint{
		{proto: "imap", port: "993", implicit: true}, {proto: "imap", port: "143"},
		{proto: "smtp", port: "465", implicit: true}, {proto: "smtp", port: "587"},
		{proto: "pop3", port: "995", implicit: true}, {proto: "pop3", port: "110"},
	}
)

// Clients finds the domain's mail client endpoints (submission, IMAP, POP3)
// from SRV records (RFC 6186, RFC 8314), its autoconfiguration file, or,
// failing both, the usual host names, and checks each as a mail client
// would: TLS offered (implicit or STARTTLS), login refused before TLS, and
// a certificate the client would accept.
type Clients struct{}

func (Clients) Meta() engine.Meta {
	return engine.Meta{
		ID:   "mail.clients",
		Name: "Mail client endpoints",
		Description: "Finds the domain's submission, IMAP, and POP3 endpoints (SRV records, autoconfiguration, usual names) " +
			"and checks their TLS, login before TLS, and certificates.",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Safe,
		Tags:          []string{"mail", "mail-client"},
		Rules:         []string{ruleClientNoTLS, ruleClientPlainAuth, ruleClientTLSFailed, ruleClientCert, ruleClientAutoPlain},
		Observes:      []string{"mail.client"},
	}
}

func (Clients) Run(ctx context.Context, env *engine.Env) error {
	domain := mailx.Domain(env)
	if domain == "" {
		return nil
	}
	eps := srvEndpoints(ctx, env, domain)
	eps = append(eps, autoconfig(ctx, env, domain)...)
	if len(eps) == 0 {
		eps = guessed(ctx, env, domain)
	}
	seen := map[string]bool{}
	tested := 0
	for _, e := range eps {
		if seen[e.addr()] {
			continue
		}
		seen[e.addr()] = true
		if env.Settings.AllowHost != nil && !env.Settings.AllowHost(e.host) {
			env.Note(e.addr() + " (" + e.source + ") was not checked: it is not an allowed target")
			continue
		}
		if p := mailx.Provider(e.host); p != "" && mailx.OrgDomain(e.host) != mailx.OrgDomain(domain) {
			env.Observe(finding.Observation{Kind: "mail.client", Subject: e.addr(), Value: e.proto,
				Data: map[string]string{"source": e.source, "provider": p, "checked": "no (run by the provider)"}})
			continue
		}
		if tested == maxEndpoints {
			env.Note("only the first " + strconv.Itoa(maxEndpoints) + " mail client endpoints were checked")
			break
		}
		tested++
		check(ctx, env, e)
	}
	return nil
}

// srvEndpoints returns the endpoints the domain's SRV records publish.
func srvEndpoints(ctx context.Context, env *engine.Env, domain string) []endpoint {
	c := mailx.DNS(env)
	var out []endpoint
	for _, s := range srvServices {
		rrs, err := c.Records(ctx, s.name+"."+domain, dns.TypeSRV)
		if err != nil {
			continue
		}
		for _, rr := range rrs {
			srv := rr.(*dns.SRV)
			target := strings.TrimSuffix(strings.ToLower(srv.Target), ".")
			if target == "" {
				continue // "." : the service is not offered
			}
			out = append(out, endpoint{proto: s.proto, host: target, port: strconv.Itoa(int(srv.Port)), implicit: s.implicit, source: "srv"})
		}
	}
	return out
}

// clientConfig is Thunderbird's autoconfiguration format.
type clientConfig struct {
	Providers []struct {
		Servers []struct {
			Type       string `xml:"type,attr"`
			Hostname   string `xml:"hostname"`
			Port       string `xml:"port"`
			SocketType string `xml:"socketType"`
		} `xml:",any"`
	} `xml:"emailProvider"`
}

// autoconfig returns the endpoints of the domain's autoconfiguration file,
// reporting servers it configures without TLS.
func autoconfig(ctx context.Context, env *engine.Env, domain string) []endpoint {
	var out []endpoint
	for _, u := range []string{"https://autoconfig." + domain + "/mail/config-v1.1.xml",
		"https://" + domain + "/.well-known/autoconfig/mail/config-v1.1.xml"} {
		ex, err := env.HTTP.Get(ctx, u)
		if err != nil || ex.Response.StatusCode != 200 {
			continue
		}
		eps, plain := parseAutoconfig(ex.Body, domain)
		for _, e := range plain {
			env.Emit(finding.Finding{RuleID: ruleClientAutoPlain, Confidence: finding.ConfidenceCertain,
				Location: finding.Location{URL: u}, Key: e.proto + "|" + e.addr(),
				Evidence: finding.Evidence{Data: map[string]string{"server": e.proto + " " + e.addr(), "socket_type": "plain"}}})
		}
		out = append(out, eps...)
		if len(out) > 0 {
			return out
		}
	}
	return out
}

// parseAutoconfig returns the servers an autoconfiguration file lists, and
// those it configures without TLS (socketType plain).
func parseAutoconfig(body []byte, domain string) (eps, plain []endpoint) {
	var cfg clientConfig
	if xml.Unmarshal(body, &cfg) != nil {
		return nil, nil
	}
	for _, p := range cfg.Providers {
		for _, s := range p.Servers {
			proto := map[string]string{"imap": "imap", "pop3": "pop3", "smtp": "smtp"}[strings.ToLower(s.Type)]
			host := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(s.Hostname, "%EMAILDOMAIN%", domain)))
			if proto == "" || host == "" || s.Port == "" {
				continue
			}
			e := endpoint{proto: proto, host: host, port: strings.TrimSpace(s.Port), implicit: strings.EqualFold(s.SocketType, "SSL"),
				source: "autoconfig"}
			if strings.EqualFold(s.SocketType, "plain") {
				plain = append(plain, e)
			}
			eps = append(eps, e)
		}
	}
	return eps, plain
}

// guessed returns the usual names' endpoints that accept connections.
func guessed(ctx context.Context, env *engine.Env, domain string) []endpoint {
	c := mailx.DNS(env)
	var out []endpoint
	for _, h := range guessHosts {
		host := h + "." + domain
		if len(c.Addrs(ctx, host)) == 0 {
			continue
		}
		for _, p := range guessPorts {
			e := p
			e.host, e.source = host, "guessed"
			dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			conn, err := env.HTTP.DialDirect(dctx, e.addr())
			cancel()
			if err != nil {
				continue
			}
			_ = conn.Close()
			out = append(out, e)
		}
	}
	return out
}

// check tests one endpoint.
func check(ctx context.Context, env *engine.Env, e endpoint) {
	loc := finding.Location{URL: e.proto + "://" + e.addr()}
	emit := func(rule string, data map[string]string) {
		data["endpoint"], data["source"] = e.addr(), e.source
		env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain, Location: loc, Evidence: finding.Evidence{Data: data}})
	}
	obs := finding.Observation{Kind: "mail.client", Subject: e.addr(), Value: e.proto, Data: map[string]string{"source": e.source}}
	defer func() { env.Observe(obs) }()
	cfg := &tls.Config{ServerName: e.host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10} //nolint:gosec // the certificate is validated below

	if e.implicit {
		obs.Data["tls"] = "implicit"
		st, err := env.HTTP.TLSHandshakeWith(ctx, e.addr(), cfg, nil)
		if err != nil {
			if isConnErr(err) {
				obs.Data["error"] = err.Error()
				env.Note("could not connect to " + e.addr() + " (" + e.source + "): " + err.Error())
				return
			}
			emit(ruleClientTLSFailed, map[string]string{"error": err.Error()})
			return
		}
		judge(env, e, st, obs.Data, emit)
		return
	}

	// The STARTTLS exchange (with its capabilities) runs before the TLS
	// handshake on the same connection.
	var in *starttls.Inspection
	var prepErr error
	st, err := env.HTTP.TLSHandshakeWith(ctx, e.addr(), cfg, func(ctx context.Context, c net.Conn) (net.Conn, error) {
		in, prepErr = starttls.Inspect(ctx, c, e.proto)
		if prepErr == nil && !in.Upgraded {
			prepErr = errNoSTARTTLS
		}
		return c, prepErr
	})
	if in != nil {
		obs.Items = in.Capabilities
		if in.PlaintextLogin {
			emit(ruleClientPlainAuth, map[string]string{"capabilities": strings.Join(in.Capabilities, " ")})
		}
	}
	switch {
	case errors.Is(prepErr, errNoSTARTTLS):
		obs.Data["tls"] = "none"
		emit(ruleClientNoTLS, map[string]string{"capabilities": strings.Join(in.Capabilities, " ")})
	case in == nil || prepErr != nil:
		if err == nil {
			err = prepErr
		}
		obs.Data["error"] = err.Error()
		env.Note("could not check " + e.addr() + " (" + e.source + "): " + err.Error())
	case err != nil:
		obs.Data["tls"] = "starttls"
		emit(ruleClientTLSFailed, map[string]string{"error": err.Error()})
	default:
		obs.Data["tls"] = "starttls"
		judge(env, e, st, obs.Data, emit)
	}
}

var errNoSTARTTLS = errors.New("STARTTLS not offered")

func isConnErr(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}

// judge validates an endpoint's certificate as a mail client does: trusted
// chain, current, and naming the host.
func judge(env *engine.Env, e endpoint, st *tls.ConnectionState, data map[string]string, emit func(string, map[string]string)) {
	data["version"] = tls.VersionName(st.Version)
	if len(st.PeerCertificates) == 0 {
		return
	}
	leaf := st.PeerCertificates[0]
	store := env.Settings.TrustStore
	if store == nil {
		store, _ = truststore.Mozilla()
	}
	var problems []string
	if store != nil && !tlsx.Verify(st.PeerCertificates, store, nil).Trusted() {
		problems = append(problems, "not trusted")
	}
	now := time.Now()
	if now.After(leaf.NotAfter) {
		problems = append(problems, "expired "+leaf.NotAfter.UTC().Format("2006-01-02"))
	} else if now.Before(leaf.NotBefore) {
		problems = append(problems, "not valid until "+leaf.NotBefore.UTC().Format("2006-01-02"))
	}
	if err := leaf.VerifyHostname(e.host); err != nil {
		problems = append(problems, "does not name "+e.host)
	}
	data["certificate"] = "valid"
	if len(problems) > 0 {
		sort.Strings(problems)
		data["certificate"] = strings.Join(problems, ", ")
		emit(ruleClientCert, map[string]string{"problems": strings.Join(problems, ", "), "subject": subject(leaf)})
	}
}

func subject(c *x509.Certificate) string {
	if len(c.DNSNames) > 0 {
		return strings.Join(c.DNSNames, ", ")
	}
	return c.Subject.String()
}
