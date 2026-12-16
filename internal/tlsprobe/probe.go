// Package tlsprobe speaks enough of SSL and TLS to enumerate what a server
// supports: protocol versions (SSL 2.0 to TLS 1.3), cipher suites and the
// server's order, named groups (including post-quantum hybrids),
// Diffie-Hellman parameters and key reuse, signature algorithms, the TLS 1.3
// downgrade sentinel, and tolerance of GREASE and large ClientHellos.
//
// It builds ClientHellos itself, because crypto/tls deliberately cannot
// offer legacy protocols and suites, and reads only the server's first
// flight: enumeration never completes a handshake. TLS 1.3 probes send an
// empty key_share, so the server names its choice of suite and group in a
// HelloRetryRequest.
package tlsprobe

import (
	"context"
	"errors"
	"net"
	"time"
)

// Dialer opens a TCP connection to the server.
type Dialer func(ctx context.Context) (net.Conn, error)

// Prober sends probes to one server.
type Prober struct {
	Dial       Dialer
	ServerName string // SNI; empty for IP addresses
	Timeout    time.Duration
	// Handshakes counts the probes sent.
	Handshakes int
	// AppData, if set, is sent after a TLS 1.3 handshake when waiting for
	// session tickets: some servers (BoringSSL's, for one) send tickets only
	// with their first application data. For HTTPS, a HEAD request.
	AppData []byte
	// DialErr is the last error opening a connection (including any
	// STARTTLS exchange the dialer performs), for explaining failures.
	DialErr error
	// SilentRetries is how many more times a ClientHello is sent when the
	// server closes without a word (ErrNoHandshake). Some servers refuse
	// that way, but a network path can drop a connection the same way now
	// and then; an alert is trusted the first time.
	SilentRetries int
	reg           *Registry
}

// New returns a prober for the server reached through dial.
func New(dial Dialer, serverName string) (*Prober, error) {
	reg, err := Default()
	if err != nil {
		return nil, err
	}
	return &Prober{Dial: dial, ServerName: serverName, Timeout: 10 * time.Second, SilentRetries: 2, reg: reg}, nil
}

// Hello sends a ClientHello and reads the server's reply. A server that
// refuses answers with an *Alert or ErrNoHandshake (after SilentRetries
// more tries); a network failure is returned as is.
func (p *Prober) Hello(ctx context.Context, h Hello) (*Response, error) {
	if h.ServerName == "" {
		h.ServerName = p.ServerName
	}
	for i := 0; ; i++ {
		resp, err := p.hello(ctx, h)
		if i >= p.SilentRetries || !errors.Is(err, ErrNoHandshake) || ctx.Err() != nil {
			return resp, err
		}
	}
}

func (p *Prober) hello(ctx context.Context, h Hello) (*Response, error) {
	conn, err := p.Dial(ctx)
	if err != nil {
		p.DialErr = err
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	p.Handshakes++
	deadline := time.Now().Add(p.Timeout)
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if _, err := conn.Write(h.Marshal()); err != nil {
		return nil, err
	}
	return readResponse(conn, deadline)
}

// SSLv2 probes for SSL 2.0, returning the cipher specs the server offers.
func (p *Prober) SSLv2(ctx context.Context) ([]uint32, bool, error) {
	conn, err := p.Dial(ctx)
	if err != nil {
		p.DialErr = err
		return nil, false, err
	}
	defer func() { _ = conn.Close() }()
	p.Handshakes++
	deadline := time.Now().Add(p.Timeout)
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(sslv2Hello()); err != nil {
		return nil, false, err
	}
	ciphers, ok := readSSLv2(conn, deadline)
	return ciphers, ok, nil
}
