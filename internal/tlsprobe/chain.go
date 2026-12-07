package tlsprobe

import (
	"context"
	"strings"
)

// Auth returns how a suite authenticates the server: "RSA", "ECDSA",
// "DSA", or "" (anonymous, PSK, and TLS 1.3 suites, which don't say).
func (s Suite) Auth() string {
	switch {
	case s.Anonymous || s.TLS13 || strings.Contains(s.KeyExchange, "PSK"):
		return ""
	case strings.Contains(s.Name, "_ECDSA_"):
		return "ECDSA"
	case strings.Contains(s.Name, "_DSS_"):
		return "DSA"
	case strings.Contains(s.Name, "RSA"):
		return "RSA"
	}
	return ""
}

// Chain asks the server for the certificate chain it serves with suites
// that authenticate with auth ("RSA", "ECDSA", or "DSA"; "" for any), in
// TLS 1.2 and earlier, where the Certificate message is in the clear. It
// returns the DER certificates, leaf first, and the version that got them,
// or nil when the server served none. Unlike crypto/tls, it reads chains
// from servers no modern client completes a handshake with: SSL 3.0 only,
// DSA certificates, DHE or Camellia suites alone.
func (p *Prober) Chain(ctx context.Context, auth string) ([][]byte, uint16) {
	var suites []uint16
	for _, s := range p.reg.Suites {
		if a := s.Auth(); a != "" && (auth == "" || a == auth) {
			suites = append(suites, s.ID)
		}
	}
	if len(suites) == 0 {
		return nil, 0
	}
	for _, v := range []uint16{TLS12, TLS11, TLS10, SSL30} {
		if ctx.Err() != nil {
			return nil, 0
		}
		resp, ok, netErr := p.offer(ctx, v, suites, p.allGroups(), defaultSigAlgs)
		if netErr {
			return nil, 0
		}
		if ok && len(resp.Certificates) > 0 {
			return resp.Certificates, v
		}
	}
	return nil, 0
}
