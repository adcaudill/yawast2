package httpx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

// LoadClientCert reads a TLS client certificate and its key: a PKCS#12
// file (.p12, .pfx) with its password, or PEM, the certificate (and any
// intermediates) and the key in one file or two (keyPath).
func LoadClientCert(certPath, keyPath, password string) (*tls.Certificate, error) {
	data, err := os.ReadFile(certPath) //nolint:gosec // a file the operator names
	if err != nil {
		return nil, err
	}
	lower := strings.ToLower(certPath)
	if strings.HasSuffix(lower, ".p12") || strings.HasSuffix(lower, ".pfx") || !strings.Contains(string(data), "-----BEGIN") {
		key, leaf, chain, err := pkcs12.DecodeChain(data, password)
		if err != nil {
			return nil, fmt.Errorf("reading the PKCS#12 file %s (is the password right?): %w", certPath, err)
		}
		c := &tls.Certificate{PrivateKey: key, Leaf: leaf, Certificate: [][]byte{leaf.Raw}}
		for _, ca := range chain {
			c.Certificate = append(c.Certificate, ca.Raw)
		}
		return c, nil
	}
	keyData := data
	if keyPath != "" {
		if keyData, err = os.ReadFile(keyPath); err != nil { //nolint:gosec // a file the operator names
			return nil, err
		}
	}
	for rest := keyData; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if strings.Contains(b.Type, "ENCRYPTED") || b.Headers["Proc-Type"] != "" {
			return nil, errors.New("an encrypted PEM key isn't supported: give a PKCS#12 file with its password, " +
				"or decrypt the key (openssl pkey -in key.pem -out plain.pem)")
		}
	}
	c, err := tls.X509KeyPair(data, keyData)
	if err != nil {
		return nil, fmt.Errorf("reading the client certificate: %w", err)
	}
	if c.Leaf == nil && len(c.Certificate) > 0 {
		c.Leaf, _ = x509.ParseCertificate(c.Certificate[0])
	}
	return &c, nil
}

// ClientCertProblem says what's wrong with a certificate's dates, or "".
func ClientCertProblem(c *tls.Certificate, now time.Time) string {
	if c == nil || c.Leaf == nil {
		return ""
	}
	switch {
	case now.After(c.Leaf.NotAfter):
		return "the client certificate expired on " + c.Leaf.NotAfter.Format("2006-01-02")
	case now.Before(c.Leaf.NotBefore):
		return "the client certificate isn't valid until " + c.Leaf.NotBefore.Format("2006-01-02")
	}
	return ""
}

// presenting returns a GetClientCertificate that presents cert whatever
// certificate authorities the server names: Go's own choice sends nothing
// when the certificate doesn't chain to one of them, which hides a server
// that would take it (an untrusted certificate), and drops a real one
// issued by an intermediate the server doesn't list.
func presenting(cert *tls.Certificate) func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert, nil }
}

// certOverrideKey carries a request's own client certificate (or none).
type certOverrideKey struct{}

type certOverride struct{ cert *tls.Certificate }

// WithClientCert sends a request with this client certificate instead of
// the scan's, or none when cert is nil, on a connection of its own: to see
// how a server treats no certificate, or an untrusted one.
func WithClientCert(ctx context.Context, cert *tls.Certificate) context.Context {
	return context.WithValue(ctx, certOverrideKey{}, certOverride{cert})
}

// ClientCert is the scan's client certificate, or nil.
func (c *Client) ClientCert() *tls.Certificate { return c.opts.ClientCert }

// ClientCertFor reports whether the scan's client certificate goes to host
// (host or host:port).
func (c *Client) ClientCertFor(host string) bool {
	if c.opts.ClientCert == nil {
		return false
	}
	if c.opts.ClientCertFor == nil {
		return true
	}
	return c.opts.ClientCertFor(hostOnly(host))
}

func hostOnly(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return strings.ToLower(h)
	}
	return strings.ToLower(strings.Trim(host, "[]"))
}

// certClients builds the clients that present the scan's certificate (hc
// and slow, over tr with it), for the hosts it goes to.
func (c *Client) certClients(tr *http.Transport, hc, slow *http.Client) {
	if c.opts.ClientCert == nil {
		return
	}
	trc := tr.Clone()
	trc.TLSClientConfig = tr.TLSClientConfig.Clone()
	trc.TLSClientConfig.GetClientCertificate = presenting(c.opts.ClientCert)
	// Servers that ask for a certificate on some paths only (Apache's and
	// IIS's per-location client authentication, in TLS 1.2) renegotiate.
	trc.TLSClientConfig.Renegotiation = tls.RenegotiateOnceAsClient
	ch := *hc
	ch.Transport = keepLocation{challengeTransport{base: trc, limit: c.opts.MaxBodyBytes}}
	cs := ch
	cs.Timeout = slow.Timeout
	c.certHC, c.certSlowHC = &ch, &cs
}

// overrideClient is a client for one request with its own certificate (or
// none), on a connection of its own.
func (c *Client) overrideClient(o certOverride, base *http.Client) *http.Client {
	tr := c.baseTr.Clone()
	tr.TLSClientConfig = c.baseTr.TLSClientConfig.Clone()
	tr.TLSClientConfig.Certificates, tr.TLSClientConfig.GetClientCertificate = nil, nil
	if o.cert != nil {
		tr.TLSClientConfig.GetClientCertificate = presenting(o.cert)
	}
	tr.DisableKeepAlives = true
	hc := *base
	hc.Transport = keepLocation{challengeTransport{base: tr, limit: c.opts.MaxBodyBytes}}
	return &hc
}
