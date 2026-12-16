package httpx

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"slices"
	"strings"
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
	prepare func(context.Context, net.Conn) (net.Conn, error)) (*tls.ConnectionState, error) {
	raw, err := c.DialDirect(ctx, addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = raw.Close() }()
	over := raw
	if prepare != nil {
		// prepare returns the connection to run TLS over: raw, or one
		// wrapping it (MS-SQL frames the handshake in TDS packets).
		if over, err = prepare(ctx, raw); err != nil {
			return nil, err
		}
	}
	_ = over.SetDeadline(time.Now().Add(c.timeout()))
	conn := tls.Client(over, cfg)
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
	if host, port, err := net.SplitHostPort(addr); err == nil && net.ParseIP(host) == nil {
		if _, pinned := c.Addresses(ctx, host); pinned != "" {
			addr = net.JoinHostPort(pinned, port)
		}
	}
	return d.DialContext(ctx, "tcp", addr)
}

// resolved is a host's addresses and the one direct connections use.
type resolved struct {
	addrs  []string
	pinned string
}

// Addresses returns host's addresses (IPv4 first, then IPv6, each in
// order), resolved once per client, and the one direct connections
// (DialDirect, TLSHandshakeWith) use: the first. Pinning them keeps the TLS
// checks' many connections on one server behind DNS round robin, so their
// results describe one server. It returns nothing when host doesn't
// resolve.
func (c *Client) Addresses(ctx context.Context, host string) ([]string, string) {
	if v, ok := c.resolved.Load(strings.ToLower(host)); ok {
		r := v.(resolved) //nolint:forcetypeassert // only resolved values are stored
		return r.addrs, r.pinned
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, ""
	}
	slices.SortStableFunc(ips, func(a, b netip.Addr) int {
		switch {
		case a.Unmap().Is4() == b.Unmap().Is4():
			return 0
		case a.Unmap().Is4():
			return -1
		}
		return 1
	})
	var r resolved
	for _, ip := range ips {
		if s := ip.Unmap().String(); !slices.Contains(r.addrs, s) {
			r.addrs = append(r.addrs, s)
		}
	}
	r.pinned = r.addrs[0]
	v, _ := c.resolved.LoadOrStore(strings.ToLower(host), r)
	r = v.(resolved) //nolint:forcetypeassert // as above
	return r.addrs, r.pinned
}
