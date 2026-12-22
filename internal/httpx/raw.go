package httpx

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Raw sends a hand-built HTTP/1.0 request for path to target's host,
// without a Host header, as legacy clients do. Servers that build redirect
// or Content-Location URLs from their own address can disclose internal IPs
// this way. Configured headers and cookies are included.
func (c *Client) Raw(ctx context.Context, target *url.URL, method, path string) (*Exchange, error) {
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

	reqURL := *target
	reqURL.Path, reqURL.RawPath, reqURL.RawQuery, reqURL.Fragment = path, "", "", ""
	req := &http.Request{Method: method, URL: &reqURL, Proto: "HTTP/1.0", ProtoMajor: 1, ProtoMinor: 0, Header: hdr}
	return c.SendRaw(ctx, target, []byte(b.String()), req)
}

// SendRaw sends raw, a complete hand-built request, exactly as given over a
// new connection from Dial (so through the proxy, if one is configured),
// and reads one response. req describes the request for evidence and for
// parsing the response (its Method matters for HEAD); configured headers
// are not added to raw. Rate limiting and request counting apply, and the
// response is recorded like any other.
func (c *Client) SendRaw(ctx context.Context, target *url.URL, raw []byte, req *http.Request) (*Exchange, error) {
	return c.SendRawWithin(ctx, target, raw, req, c.timeout())
}

// SendRawWithin is SendRaw waiting at most wait for the whole response.
// When none comes in time, the error is os.ErrDeadlineExceeded (with the
// connection closed): timing checks tell a server that waits for more
// from one that answers.
func (c *Client) SendRawWithin(ctx context.Context, target *url.URL, raw []byte, req *http.Request, wait time.Duration) (*Exchange, error) {
	if !c.opts.Scope.Allows(req.URL) {
		c.outOfScope.Add(1)
		return nil, ErrOutOfScope
	}
	if err := c.throttle.wait(ctx); err != nil {
		return nil, err
	}
	if c.limiter != nil {
		if err := c.limiter.Wait(ctx); err != nil {
			return nil, err
		}
	}
	conn, err := c.Dial(ctx, target)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(wait))
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	return c.exchangeOn(ctx, conn, bufio.NewReader(conn), raw, req)
}

// SendRawPipeline writes raw, several requests at once, over a new
// connection from Dial and reads one response for each of reqs (which
// describe them, in order), waiting at most wait in all. It returns the
// responses read before an error: request smuggling checks read what a
// front end answered to each request on one connection.
func (c *Client) SendRawPipeline(ctx context.Context, target *url.URL, raw []byte, reqs []*http.Request, wait time.Duration) ([]*Exchange, error) {
	for _, r := range reqs {
		if !c.opts.Scope.Allows(r.URL) {
			c.outOfScope.Add(1)
			return nil, ErrOutOfScope
		}
	}
	for range reqs {
		if err := c.throttle.wait(ctx); err != nil {
			return nil, err
		}
		if c.limiter != nil {
			if err := c.limiter.Wait(ctx); err != nil {
				return nil, err
			}
		}
	}
	conn, err := c.Dial(ctx, target)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(wait))
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	br := bufio.NewReader(conn)
	var out []*Exchange
	for i, r := range reqs {
		w := raw
		if i > 0 {
			w = nil // written with the first
		}
		ex, err := c.exchangeOn(ctx, conn, br, w, r)
		if err != nil {
			return out, err
		}
		out = append(out, ex)
	}
	return out, nil
}

// SendRawTunnel sends connect, a hand-built CONNECT request (connectReq
// describes it), over a new connection from Dial, and reads its answer.
// When the server agrees (2xx), it sends raw through the tunnel and reads
// that response too (through is nil otherwise): whether the server tunnels
// to hosts other than itself. Scope is the target's: neither request goes
// anywhere but to it.
func (c *Client) SendRawTunnel(ctx context.Context, target *url.URL, connect []byte, connectReq *http.Request,
	raw []byte, req *http.Request) (tunnel, through *Exchange, err error) {
	if !c.opts.Scope.Allows(connectReq.URL) || !c.opts.Scope.Allows(req.URL) {
		c.outOfScope.Add(1)
		return nil, nil, ErrOutOfScope
	}
	for range 2 {
		if err := c.throttle.wait(ctx); err != nil {
			return nil, nil, err
		}
		if c.limiter != nil {
			if err := c.limiter.Wait(ctx); err != nil {
				return nil, nil, err
			}
		}
	}
	conn, err := c.Dial(ctx, target)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * c.timeout()))
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	br := bufio.NewReader(conn)
	// A 2xx answer to CONNECT has no body (the tunnel follows it), which
	// http.ReadResponse knows only of answers to HEAD.
	head := *connectReq
	head.Method = http.MethodHead
	if tunnel, err = c.exchangeOn(ctx, conn, br, connect, &head); err != nil {
		return nil, nil, err
	}
	tunnel.Request, tunnel.Response.Request = connectReq, connectReq
	if tunnel.Response.StatusCode/100 != 2 {
		return tunnel, nil, nil
	}
	through, err = c.exchangeOn(ctx, conn, br, raw, req)
	return tunnel, through, err
}

// exchangeOn writes raw on conn and reads one response from br.
func (c *Client) exchangeOn(ctx context.Context, conn net.Conn, br *bufio.Reader, raw []byte, req *http.Request) (*Exchange, error) {
	c.count.Add(1)
	start := time.Now()
	if _, err := conn.Write(raw); err != nil {
		return nil, err
	}
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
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
	secrets := slices.Clone(c.secrets)
	if s := c.session.Load(); s != nil {
		secrets = append(secrets, s.Secrets...)
	}
	ex := &Exchange{secrets: secrets, Request: req, Response: resp, Body: body, Truncated: truncated, Duration: time.Since(start)}
	if refusedAsTooMany(resp) {
		// The target's limit, not the probe's answer: every request
		// waits, and the probe gets none.
		did, _ := c.throttle.hit(resp, start)
		c.recordRefusal(req, resp, start, did)
		c.throttle.gaveUp.Add(1)
		countThrottled(ctx)
		return nil, ErrThrottled
	}
	c.recordServerError(ex)
	return ex, nil
}

// maxRawHead bounds the header block RawHead reads.
const maxRawHead = 32 << 10

// RawHead sends req as built (its own headers, none added) over a new
// connection from Dial and returns the response's header block, the status
// line through the blank line, unparsed: what a check needs when Go's
// parser refuses a response (a header line with a bare carriage return)
// and the bytes themselves are the evidence. Scope, rate limiting and
// request counting apply; the body isn't read.
func (c *Client) RawHead(ctx context.Context, req *http.Request) ([]byte, error) {
	if !c.opts.Scope.Allows(req.URL) {
		c.outOfScope.Add(1)
		return nil, ErrOutOfScope
	}
	if err := c.throttle.wait(ctx); err != nil {
		return nil, err
	}
	if c.limiter != nil {
		if err := c.limiter.Wait(ctx); err != nil {
			return nil, err
		}
	}
	var raw strings.Builder
	r := req.Clone(ctx)
	r.Close = true
	if r.Header.Get("User-Agent") == "" {
		r.Header.Set("User-Agent", c.opts.UserAgent)
	}
	if err := r.Write(&raw); err != nil {
		return nil, err
	}
	conn, err := c.Dial(ctx, req.URL)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(c.timeout()))
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	c.count.Add(1)
	if _, err := io.WriteString(conn, raw.String()); err != nil {
		return nil, err
	}
	var head []byte
	buf := make([]byte, 4096)
	for len(head) < maxRawHead {
		n, err := conn.Read(buf)
		head = append(head, buf[:n]...)
		if i := strings.Index(string(head), "\r\n\r\n"); i >= 0 {
			return head[:i+4], nil
		}
		if err != nil {
			if len(head) > 0 && errors.Is(err, io.EOF) {
				return head, nil
			}
			return nil, err
		}
	}
	return head, nil
}
