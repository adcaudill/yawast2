package grpcx

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/httpx"
)

// Protocol is how a service is reached.
type Protocol string

// Protocols.
const (
	// Native is gRPC over HTTP/2: TLS, or cleartext with prior knowledge.
	Native Protocol = "grpc"
	// Web is gRPC-Web (binary): over HTTP/1.1 or HTTP/2, through a proxy
	// (Envoy) or a server that speaks it (Connect, grpc-web wrappers).
	Web Protocol = "grpc-web"
)

// Doer sends requests: *httpx.Client.
type Doer interface {
	Do(*http.Request) (*httpx.Exchange, error)
}

// ErrNotGRPC says nothing at the URL answers as gRPC.
var ErrNotGRPC = errors.New("grpcx: not a gRPC service")

// Client calls one gRPC server.
type Client struct {
	http     Doer
	Base     *url.URL // scheme, host, and any path prefix the services are under
	Protocol Protocol
	// Header is sent with every call (metadata: a token).
	Header http.Header
	// Context wraps each call's context (httpx.Anonymous).
	Context func(context.Context) context.Context
}

// New returns a client for the server at base.
func New(d Doer, base *url.URL, p Protocol) *Client {
	b := *base
	b.Path, b.RawQuery, b.Fragment = strings.TrimSuffix(b.Path, "/"), "", ""
	return &Client{http: d, Base: &b, Protocol: p}
}

// Clone is the client, sending other metadata and context.
func (c *Client) Clone(header http.Header, wrap func(context.Context) context.Context) *Client {
	return &Client{http: c.http, Base: c.Base, Protocol: c.Protocol, Header: header, Context: wrap}
}

// URL is a method's URL: /package.Service/Method under the base.
func (c *Client) URL(fullMethod string) *url.URL {
	u := *c.Base
	u.Path = c.Base.Path + "/" + strings.TrimPrefix(fullMethod, "/")
	return &u
}

// ContentType is the protocol's request content type.
func (c *Client) ContentType() string {
	if c.Protocol == Web {
		return "application/grpc-web+proto"
	}
	return "application/grpc"
}

// Headers are a call's headers: the content type, TE for native gRPC, and
// the client's metadata.
func (c *Client) Headers() http.Header {
	h := http.Header{}
	h.Set("Content-Type", c.ContentType())
	if c.Protocol == Native {
		h.Set("TE", "trailers")
	} else {
		h.Set("X-Grpc-Web", "1")
		h.Set("X-User-Agent", "grpc-web-javascript/0.1")
	}
	h.Set("Accept", c.ContentType())
	for k, vs := range c.Header {
		h[k] = append([]string(nil), vs...)
	}
	return h
}

// Result is a call's reply.
type Result struct {
	Status   Status
	Messages [][]byte
	Exchange *httpx.Exchange
	// GRPC says the reply was gRPC (its content type, or a status).
	GRPC bool
}

// OK reports a call that succeeded.
func (r *Result) OK() bool { return r != nil && r.GRPC && r.Status.Known && r.Status.Code == OK }

// Invoke calls a unary method with a message (encoded protobuf; several
// for a client stream), and returns its reply.
func (c *Client) Invoke(ctx context.Context, fullMethod string, msgs ...[]byte) (*Result, error) {
	var body bytes.Buffer
	for _, m := range msgs {
		body.Write(Frame(m))
	}
	if c.Context != nil {
		ctx = c.Context(ctx)
	}
	if c.Protocol == Native {
		ctx = httpx.HTTP2(ctx)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL(fullMethod).String(), &body)
	if err != nil {
		return nil, err
	}
	req.Header = c.Headers()
	ex, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	return ParseReply(ex), nil
}

// InvokeFramed calls a method with a body already framed (a compressed
// message, an oversized one), and extra headers (grpc-encoding).
func (c *Client) InvokeFramed(ctx context.Context, fullMethod string, framed []byte, extra http.Header) (*Result, error) {
	if c.Context != nil {
		ctx = c.Context(ctx)
	}
	if c.Protocol == Native {
		ctx = httpx.HTTP2(ctx)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL(fullMethod).String(), bytes.NewReader(framed))
	if err != nil {
		return nil, err
	}
	req.Header = c.Headers()
	for k, vs := range extra {
		req.Header[k] = append([]string(nil), vs...)
	}
	ex, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	return ParseReply(ex), nil
}

// ParseReply reads a reply: its framing (binary, or gRPC-Web's text form)
// and status.
func ParseReply(ex *httpx.Exchange) *Result {
	r := &Result{Exchange: ex}
	ct := strings.ToLower(ex.Response.Header.Get("Content-Type"))
	body := ex.Raw
	if body == nil {
		body = ex.Body
	}
	if strings.HasPrefix(ct, "application/grpc-web-text") {
		body = webText(body)
	}
	msgs, trailer, err := Unframe(body)
	if err == nil {
		r.Messages = msgs
	}
	r.Status = statusOf(ex.Response, trailer)
	r.GRPC = strings.HasPrefix(ct, "application/grpc") || r.Status.Known
	return r
}

// Probe finds out whether u serves gRPC, and how: a call of the reflection
// service (which answers, or says it isn't there, either way in gRPC), as
// native gRPC, then as gRPC-Web. It returns the client and the probe's
// result.
func Probe(ctx context.Context, d Doer, u *url.URL, protocols ...Protocol) (*Client, *Result, error) {
	if len(protocols) == 0 {
		protocols = []Protocol{Native, Web}
	}
	for _, p := range protocols {
		c := New(d, u, p)
		r, err := c.Invoke(ctx, reflectV1+"/ServerReflectionInfo", listServicesRequest())
		if err != nil {
			if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
			continue
		}
		if r.GRPC {
			return c, r, nil
		}
	}
	return nil, nil, ErrNotGRPC
}
