package httpx

import (
	"context"
	"crypto/tls"
	"net"
	"time"
)

// TLSHandshake connects to addr (host:port) and performs a TLS handshake
// with cfg, returning the connection state; the connection is then closed.
//
// It connects directly, never through the configured proxy: TLS checks must
// see the target's TLS, and an intercepting proxy (Burp) would terminate it
// and present its own. Rate limiting and request counting apply.
func (c *Client) TLSHandshake(ctx context.Context, addr string, cfg *tls.Config) (*tls.ConnectionState, error) {
	return c.TLSHandshakeWith(ctx, addr, cfg, nil)
}

// TLSHandshakeWith is TLSHandshake with prepare, if not nil, run on the
// connection first: a STARTTLS exchange, for protocols that upgrade to TLS
// in-band.
func (c *Client) TLSHandshakeWith(ctx context.Context, addr string, cfg *tls.Config,
	prepare func(context.Context, net.Conn) error) (*tls.ConnectionState, error) {
	raw, err := c.DialDirect(ctx, addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = raw.Close() }()
	if prepare != nil {
		if err := prepare(ctx, raw); err != nil {
			return nil, err
		}
	}
	_ = raw.SetDeadline(time.Now().Add(c.timeout()))
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	state := conn.ConnectionState()
	return &state, nil
}

// DialDirect opens a TCP connection to addr directly, never through the
// configured proxy, for TLS checks that speak the protocol themselves (see
// TLSHandshake). Rate limiting and request counting apply: each connection
// counts as a request.
func (c *Client) DialDirect(ctx context.Context, addr string) (net.Conn, error) {
	if c.limiter != nil {
		if err := c.limiter.Wait(ctx); err != nil {
			return nil, err
		}
	}
	c.count.Add(1)
	d := &net.Dialer{Timeout: c.timeout()}
	return d.DialContext(ctx, "tcp", addr)
}
