package httpx

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

// Proxy schemes the client supports, for both ordinary and hand-built
// requests.
var proxySchemes = map[string]string{"http": "80", "https": "443", "socks5": "1080", "socks5h": "1080"}

func parseProxy(raw string) (*url.URL, error) {
	pu, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy: %w", err)
	}
	if _, ok := proxySchemes[pu.Scheme]; !ok || pu.Host == "" {
		return nil, fmt.Errorf("invalid proxy %q: want http://, https://, socks5://, or socks5h:// with a host", raw)
	}
	return pu, nil
}

// hostPort returns u's host:port, using the scheme's default port.
func hostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = proxySchemes[u.Scheme]
	}
	return net.JoinHostPort(u.Hostname(), port)
}

func (c *Client) timeout() time.Duration {
	if c.opts.Timeout > 0 {
		return c.opts.Timeout
	}
	return 15 * time.Second
}

// Dial opens a connection to target's host and port for a hand-built
// request, with TLS for https targets. When a proxy is configured the
// connection is tunneled through it (HTTP CONNECT, or SOCKS5), so the
// request still reaches an intercepting proxy such as Burp and is logged
// with the rest of the scan.
//
// Checks must not open connections themselves: use Dial, or SendRaw, so
// proxying, TLS settings, rate limiting, and request counting apply.
func (c *Client) Dial(ctx context.Context, target *url.URL) (net.Conn, error) {
	conn, _, err := c.DialALPN(ctx, target, nil)
	return conn, err
}

// DialALPN is Dial offering protos in TLS's ALPN extension (none when
// empty); it returns the protocol the server chose ("" for none, and for
// http targets).
func (c *Client) DialALPN(ctx context.Context, target *url.URL, protos []string) (net.Conn, string, error) {
	conn, err := c.dialTCP(ctx, hostPort(target))
	if err != nil {
		return nil, "", err
	}
	if target.Scheme != "https" {
		return conn, "", nil
	}
	cfg := scanTLS(c.opts.InsecureSkipVerify)
	cfg.NextProtos = protos
	if o, ok := ctx.Value(certOverrideKey{}).(certOverride); ok {
		if o.cert != nil {
			cfg.GetClientCertificate = presenting(o.cert)
		}
	} else if c.ClientCertFor(target.Host) && ctx.Value(anonymousCtxKey{}) == nil {
		cfg.GetClientCertificate = presenting(c.opts.ClientCert)
		cfg.Renegotiation = tls.RenegotiateOnceAsClient
	}
	if net.ParseIP(target.Hostname()) == nil {
		cfg.ServerName = target.Hostname()
	}
	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, "", err
	}
	return tc, tc.ConnectionState().NegotiatedProtocol, nil
}

func (c *Client) dialTCP(ctx context.Context, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: c.timeout()}
	if c.proxy == nil {
		return d.DialContext(ctx, "tcp", addr)
	}
	switch c.proxy.Scheme {
	case "socks5", "socks5h":
		var auth *proxy.Auth
		if u := c.proxy.User; u != nil {
			pw, _ := u.Password()
			auth = &proxy.Auth{User: u.Username(), Password: pw}
		}
		sd, err := proxy.SOCKS5("tcp", hostPort(c.proxy), auth, d)
		if err != nil {
			return nil, err
		}
		conn, err := sd.(proxy.ContextDialer).DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("socks proxy: %w", err)
		}
		return conn, nil
	default:
		return c.connect(ctx, d, addr)
	}
}

// connect opens a tunnel to addr through an HTTP(S) proxy with CONNECT, the
// way net/http does for https URLs. It is used for http targets too, so a
// hand-built request crosses the proxy byte for byte: a proxy forwarding an
// absolute-form request would rewrite it (adding a Host header, for one).
func (c *Client) connect(ctx context.Context, d *net.Dialer, addr string) (_ net.Conn, err error) {
	conn, err := d.DialContext(ctx, "tcp", hostPort(c.proxy))
	if err != nil {
		return nil, fmt.Errorf("proxy: %w", err)
	}
	defer func() {
		if err != nil {
			_ = conn.Close()
		}
	}()
	_ = conn.SetDeadline(time.Now().Add(c.timeout()))
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	if c.proxy.Scheme == "https" {
		cfg := &tls.Config{ServerName: c.proxy.Hostname(), InsecureSkipVerify: c.opts.InsecureSkipVerify} //nolint:gosec // matches the scan's TLS setting
		tc := tls.Client(conn, cfg)
		if err = tc.HandshakeContext(ctx); err != nil {
			return nil, fmt.Errorf("proxy: %w", err)
		}
		conn = tc
	}

	hdr := http.Header{}
	if c.opts.UserAgent != "" {
		hdr.Set("User-Agent", c.opts.UserAgent)
	}
	if u := c.proxy.User; u != nil {
		pw, _ := u.Password()
		hdr.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(u.Username()+":"+pw)))
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: addr}, Host: addr, Header: hdr}
	if err = req.Write(conn); err != nil {
		return nil, fmt.Errorf("proxy: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return nil, fmt.Errorf("proxy: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		_ = resp.Body.Close()
		return nil, fmt.Errorf("proxy refused CONNECT to %s: %s %s", addr, resp.Status, strings.TrimSpace(string(msg)))
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		// Bytes after the proxy's response belong to the tunnel.
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// legacySuites are every cipher suite Go implements, its insecure ones
// included: Go's defaults leave out RSA key exchange and 3DES, which old
// servers (IIS, load balancers, appliances) may offer alone. The scan must
// reach them to test them; the TLS checks report the weak suites.
var legacySuites = func() []uint16 {
	var ids []uint16
	for _, s := range tls.CipherSuites() {
		ids = append(ids, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		ids = append(ids, s.ID)
	}
	return ids
}()

// scanTLS is the TLS configuration of the scan's requests: any protocol
// from TLS 1.0, any suite, and, unless the caller asks, no certificate
// verification (the TLS checks judge the certificate).
func scanTLS(insecure bool) *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: insecure, //nolint:gosec // a scanner must reach misconfigured hosts
		MinVersion:         tls.VersionTLS10,
		CipherSuites:       legacySuites,
	}
}
