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
	if c.limiter != nil {
		if err := c.limiter.Wait(ctx); err != nil {
			return nil, err
		}
	}
	c.count.Add(1)
	d := &net.Dialer{Timeout: c.timeout()}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = raw.Close() }()
	_ = raw.SetDeadline(time.Now().Add(c.timeout()))
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	state := conn.ConnectionState()
	return &state, nil
}
