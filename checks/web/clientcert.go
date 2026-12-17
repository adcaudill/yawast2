package web

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(ClientCert{}) }

const ruleClientCertUntrusted = "tls.client-cert.untrusted-accepted"

// ClientCert looks at how an HTTPS target treats client certificates
// (mutual TLS): whether it asks for one, which certificate authorities it
// names, whether it requires one, and whether it takes a certificate no
// authority it should trust signed (one yawast makes up), as a server
// that checks only that a certificate was sent does.
type ClientCert struct{}

func (ClientCert) Meta() engine.Meta {
	return engine.Meta{
		ID:   "tls.client-cert",
		Name: "TLS client certificates",
		Description: "Finds whether an HTTPS target asks for a TLS client certificate (mutual TLS), which certificate " +
			"authorities it names, and whether it requires one, and reports a target that takes a self-signed client " +
			"certificate yawast makes up, as if any certificate were proof of identity.",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Safe,
		Tags:          []string{"tls", "auth"},
		Rules:         []string{ruleClientCertUntrusted},
		Observes:      []string{"tls.client-auth"},
	}
}

func (ClientCert) Run(ctx context.Context, env *engine.Env) error {
	if env.Target.Scheme != "https" {
		return nil
	}
	requested, cas, err := certRequest(ctx, env)
	if err != nil || !requested {
		return nil
	}
	fake, err := untrustedCert()
	if err != nil {
		return err
	}
	type try struct {
		ex  *httpx.Exchange
		err error
	}
	get := func(c *tls.Certificate) try {
		req, err := http.NewRequestWithContext(httpx.WithClientCert(ctx, c), http.MethodGet, env.Target.String(), nil)
		if err != nil {
			return try{err: err}
		}
		ex, err := env.HTTP.Do(req)
		return try{ex, err}
	}
	none, untrusted := get(nil), get(fake)
	var own try
	if env.HTTP.ClientCertFor(env.Target.Host) {
		own = get(env.HTTP.ClientCert())
	}
	refused := func(t try) bool {
		if t.err != nil {
			return true
		}
		switch t.ex.Response.StatusCode {
		case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, 495, 496:
			return true
		}
		return false
	}
	o := finding.Observation{Kind: "tls.client-auth", Subject: env.Target.Host, Data: map[string]string{}}
	if len(cas) > 0 {
		o.Items = cas
		o.Data["acceptable_cas"] = strings.Join(cas, "; ")
	}
	o.Value = "optional"
	if refused(none) {
		o.Value = "required"
	}
	o.Data["without_certificate"] = outcome(none.ex, none.err)
	o.Data["untrusted_certificate"] = outcome(untrusted.ex, untrusted.err)
	if own.ex != nil || own.err != nil {
		o.Data["scan_certificate"] = outcome(own.ex, own.err)
	}
	env.Observe(o)
	if o.Value == "required" && !env.HTTP.ClientCertFor(env.Target.Host) {
		env.Note("the server requires a TLS client certificate, which the scan didn't have: give one with --client-cert to test what's behind it")
	}

	accepted := false
	switch {
	case untrusted.err != nil || refused(untrusted):
	case refused(none):
		accepted = true // refused without one, taken with a made-up one
	case own.ex != nil && !refused(own) && !similar(own.ex, none.ex) && similar(own.ex, untrusted.ex):
		accepted = true // optional, and the made-up one unlocks what the real one does
	}
	if !accepted {
		return nil
	}
	ev := untrusted.ex.Evidence()
	ev.Payload = "a self-signed client certificate (CN=yawast-untrusted-client)"
	ev.Data = map[string]string{"without_certificate": outcome(none.ex, none.err), "untrusted_certificate": outcome(untrusted.ex, untrusted.err)}
	if len(cas) > 0 {
		ev.Data["acceptable_cas"] = strings.Join(cas, "; ")
	}
	env.Emit(finding.Finding{RuleID: ruleClientCertUntrusted, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: env.Target.String(), Method: http.MethodGet}, Evidence: ev})
	return nil
}

// certRequest shakes hands with the target, through the scan's connection
// (and proxy), without a certificate, and reports whether the server asked
// for one and the authorities it named.
func certRequest(ctx context.Context, env *engine.Env) (bool, []string, error) {
	plain := *env.Target
	plain.Scheme = "http"
	if plain.Port() == "" {
		plain.Host = net.JoinHostPort(env.Target.Hostname(), "443")
	}
	conn, err := env.HTTP.Dial(ctx, &url.URL{Scheme: "http", Host: plain.Host})
	if err != nil {
		return false, nil, err
	}
	defer conn.Close()
	requested := false
	var cas []string
	cfg := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // looking at the handshake, not trusting the server
		GetClientCertificate: func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			requested = true
			for _, raw := range info.AcceptableCAs {
				var rdn pkix.RDNSequence
				if _, err := asn1Unmarshal(raw, &rdn); err == nil {
					var n pkix.Name
					n.FillFromRDNSequence(&rdn)
					cas = append(cas, n.String())
				}
			}
			return &tls.Certificate{}, nil
		},
	}
	if net.ParseIP(env.Target.Hostname()) == nil {
		cfg.ServerName = env.Target.Hostname()
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	tc := tls.Client(conn, cfg)  //nolint:forbidigo // over env.HTTP.Dial's connection (and proxy): the handshake is what's examined
	_ = tc.HandshakeContext(ctx) // a server that requires one may refuse here: asked all the same
	return requested, cas, nil
}

// untrustedCert is a self-signed client certificate no server should trust.
func untrustedCert() (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "yawast-untrusted-client", Organization: []string{"yawast"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	leaf, _ := x509.ParseCertificate(der)
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

// outcome says how a request ended: its status, or its error.
func outcome(ex *httpx.Exchange, err error) string {
	if err != nil {
		msg := err.Error()
		if i := strings.LastIndex(msg, ": "); i >= 0 && strings.Contains(msg[i:], "tls") {
			msg = msg[i+2:]
		}
		return "refused: " + msg
	}
	if ex == nil {
		return ""
	}
	return strconv.Itoa(ex.Response.StatusCode)
}

// similar reports two answers with the same status and much the same body.
func similar(a, b *httpx.Exchange) bool {
	if a == nil || b == nil || a.Response.StatusCode != b.Response.StatusCode {
		return false
	}
	if len(a.Body) == 0 && len(b.Body) == 0 {
		return true
	}
	la, lb := len(a.Body), len(b.Body)
	if la > lb {
		la, lb = lb, la
	}
	return bytes.Equal(a.Body, b.Body) || (lb > 0 && la*10 >= lb*9)
}

func asn1Unmarshal(b []byte, v any) ([]byte, error) { return asn1.Unmarshal(b, v) }
