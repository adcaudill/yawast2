package httpx

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrProxied is returned by Raw when a proxy is configured: hand-built
// requests are sent directly and would bypass it.
var ErrProxied = errors.New("raw requests cannot be sent through the configured proxy")

// Raw sends a hand-built HTTP/1.0 request for path to target's host,
// without a Host header, as legacy clients do. Servers that build redirect
// or Content-Location URLs from their own address can disclose internal IPs
// this way. Configured headers and cookies are included; rate limiting and
// request counting apply.
func (c *Client) Raw(ctx context.Context, target *url.URL, method, path string) (*Exchange, error) {
	if c.opts.Proxy != "" {
		return nil, ErrProxied
	}
	if c.limiter != nil {
		if err := c.limiter.Wait(ctx); err != nil {
			return nil, err
		}
	}

	hdr := http.Header{}
	hdr.Set("User-Agent", c.opts.UserAgent)
	hdr.Set("Accept", "*/*")
	for k, vs := range c.opts.Headers {
		if !strings.EqualFold(k, "Host") {
			hdr[http.CanonicalHeaderKey(k)] = vs
		}
	}
	if c.opts.Cookie != "" {
		hdr.Set("Cookie", c.opts.Cookie)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.0\r\n", method, path)
	_ = hdr.Write(&b)
	b.WriteString("\r\n")

	host := target.Hostname()
	port := target.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[target.Scheme]
	}
	timeout := c.opts.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	d := &net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	if target.Scheme == "https" {
		cfg := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // scanner must reach misconfigured hosts
		if net.ParseIP(host) == nil {
			cfg.ServerName = host
		}
		tc := tls.Client(conn, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = tc
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	c.count.Add(1)
	start := time.Now()
	if _, err := io.WriteString(conn, b.String()); err != nil {
		return nil, err
	}
	reqURL := *target
	reqURL.Path, reqURL.RawPath, reqURL.RawQuery, reqURL.Fragment = path, "", "", ""
	req := &http.Request{Method: method, URL: &reqURL, Proto: "HTTP/1.0", ProtoMajor: 1, ProtoMinor: 0, Header: hdr}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, c.opts.MaxBodyBytes+1))
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	truncated := int64(len(body)) > c.opts.MaxBodyBytes
	if truncated {
		body = body[:c.opts.MaxBodyBytes]
	}
	return &Exchange{Request: req, Response: resp, Body: body, Truncated: truncated, Duration: time.Since(start)}, nil
}
