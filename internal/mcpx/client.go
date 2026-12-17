// Package mcpx is a client for Model Context Protocol servers over HTTP, for
// testing them: it speaks the stateless protocol of 2026-07-28 (server/discover,
// with the Mcp-Method and Mcp-Name headers), the session-based Streamable
// HTTP of 2025-03-26 to 2025-11-25 (initialize, Mcp-Session-Id), and the
// deprecated HTTP+SSE transport (an event stream, and a message URL). It
// lists what a server offers, sends requests a check can alter, and turns
// tool and prompt arguments into injection points.
package mcpx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/adcaudill/yawast2/internal/httpx"
)

// Protocol versions.
const (
	// ModernVersion is the stateless revision: no handshake, no session.
	ModernVersion = "2026-07-28"
	// SessionVersion is the last revision with initialize and sessions.
	SessionVersion = "2025-11-25"
)

// Meta keys of the stateless revision, sent in each request's params._meta.
const (
	metaVersion      = "io.modelcontextprotocol/protocolVersion"
	metaCapabilities = "io.modelcontextprotocol/clientCapabilities"
	metaClientInfo   = "io.modelcontextprotocol/clientInfo"
	metaServerInfo   = "io.modelcontextprotocol/serverInfo"
)

// Transport is how a server is reached.
type Transport string

// Transports.
const (
	// Modern is Streamable HTTP at 2026-07-28: every request stands alone.
	Modern Transport = "streamable-http-stateless"
	// Session is Streamable HTTP before 2026-07-28: initialize, then
	// requests carry Mcp-Session-Id.
	Session Transport = "streamable-http"
	// SSE is the HTTP+SSE transport of 2024-11-05: replies come on a GET
	// event stream, requests go to the message URL it names.
	SSE Transport = "http+sse"
)

// Doer sends requests: *httpx.Client.
type Doer interface {
	Do(*http.Request) (*httpx.Exchange, error)
	Stream(*http.Request) (*httpx.Exchange, error)
}

// ErrNotMCP says the URL doesn't answer as an MCP server.
var ErrNotMCP = errors.New("mcpx: not an MCP server")

// AuthError is a server's refusal for want of credentials (401 or 403).
type AuthError struct{ Exchange *httpx.Exchange }

func (e *AuthError) Error() string {
	return fmt.Sprintf("mcpx: refused (%d)", e.Exchange.Response.StatusCode)
}

// RPCError is a JSON-RPC error.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *RPCError) Error() string { return fmt.Sprintf("mcpx: error %d: %s", e.Code, e.Message) }

// Reply is a server's answer to one request.
type Reply struct {
	Result   json.RawMessage
	Error    *RPCError
	Exchange *httpx.Exchange // the POST (for SSE, its 202; the reply came on the stream)
}

// Info is what the server said about itself.
type Info struct {
	Name, Version string
	Instructions  string
	Capabilities  map[string]any
	Versions      []string // supported versions (server/discover)
}

// Has reports whether the server declared a capability (or declared none:
// then nothing can be ruled out).
func (i Info) Has(capability string) bool {
	if i.Capabilities == nil {
		return true
	}
	_, ok := i.Capabilities[capability]
	return ok
}

// Client talks to one MCP server.
type Client struct {
	http      Doer
	Endpoint  *url.URL // where requests are POSTed (for SSE, the message URL)
	StreamURL *url.URL // the SSE transport's event stream
	Transport Transport
	Version   string
	SessionID string
	Info      Info
	// Header is sent with every request (a made-up token, an Origin).
	Header http.Header
	// Context wraps each request's context (httpx.Anonymous).
	Context func(context.Context) context.Context
	// Hello is the exchange that showed the server: server/discover's or
	// initialize's.
	Hello *httpx.Exchange

	nextID atomic.Int64
	sse    *sseConn
}

// Options for Connect.
type Options struct {
	Header  http.Header
	Context func(context.Context) context.Context
	// Transports to try, in order (default: Modern, Session, SSE).
	Transports []Transport
}

// Connect finds out how the server at u speaks: the stateless revision
// (server/discover), then initialize, then the SSE transport (a GET stream).
// It returns an *AuthError when the server wants credentials, and ErrNotMCP
// when nothing answered as MCP.
func Connect(ctx context.Context, d Doer, u *url.URL, opts Options) (*Client, error) {
	order := opts.Transports
	if len(order) == 0 {
		order = []Transport{Modern, Session, SSE}
	}
	var authErr error
	for _, t := range order {
		c := &Client{http: d, Endpoint: u, Transport: t, Header: opts.Header, Context: opts.Context}
		var err error
		switch t {
		case Modern:
			err = c.discover(ctx)
		case Session:
			err = c.initialize(ctx)
		case SSE:
			err = c.openSSE(ctx)
		}
		if err == nil {
			return c, nil
		}
		var ae *AuthError
		if errors.As(err, &ae) && authErr == nil {
			authErr = err
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if authErr != nil {
		return nil, authErr
	}
	return nil, ErrNotMCP
}

// Clone returns a client for the same server and transport, without a
// session, with its own header and context: to ask as someone else.
func (c *Client) Clone(header http.Header, wrap func(context.Context) context.Context) *Client {
	return &Client{http: c.http, Endpoint: c.Endpoint, StreamURL: c.StreamURL, Transport: c.Transport,
		Version: c.Version, Info: c.Info, Header: header, Context: wrap}
}

// Start makes a clone ready to send: a session of its own (Session), a
// stream of its own (SSE). Modern clients need nothing.
func (c *Client) Start(ctx context.Context) error {
	switch c.Transport {
	case Session:
		return c.initialize(ctx)
	case SSE:
		return c.openSSE(ctx)
	}
	return nil
}

func (c *Client) ctx(ctx context.Context) context.Context {
	if c.Context != nil {
		return c.Context(ctx)
	}
	return ctx
}

func (c *Client) discover(ctx context.Context) error {
	c.Version = ModernVersion
	r, err := c.Call(ctx, "server/discover", nil)
	if err != nil {
		return err
	}
	var res struct {
		SupportedVersions []string       `json:"supportedVersions"`
		Capabilities      map[string]any `json:"capabilities"`
		Instructions      string         `json:"instructions"`
		Meta              map[string]struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"_meta"`
	}
	if r.Error != nil || json.Unmarshal(r.Result, &res) != nil || (res.SupportedVersions == nil && res.Capabilities == nil) {
		return ErrNotMCP
	}
	modern := false
	for _, v := range res.SupportedVersions {
		modern = modern || v >= ModernVersion
	}
	if !modern {
		return ErrNotMCP
	}
	c.Info = Info{Capabilities: res.Capabilities, Instructions: res.Instructions, Versions: res.SupportedVersions}
	if si, ok := res.Meta[metaServerInfo]; ok {
		c.Info.Name, c.Info.Version = si.Name, si.Version
	}
	c.Hello = r.Exchange
	return nil
}

func (c *Client) initialize(ctx context.Context) error {
	c.Version = SessionVersion
	c.SessionID = ""
	params := map[string]any{"protocolVersion": SessionVersion, "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "yawast", "version": "1"}}
	r, err := c.Call(ctx, "initialize", params)
	if err != nil {
		return err
	}
	var res struct {
		ProtocolVersion string         `json:"protocolVersion"`
		Capabilities    map[string]any `json:"capabilities"`
		Instructions    string         `json:"instructions"`
		ServerInfo      struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
	}
	if r.Error != nil || json.Unmarshal(r.Result, &res) != nil || res.ProtocolVersion == "" {
		return ErrNotMCP
	}
	c.Version = res.ProtocolVersion
	if r.Exchange != nil && c.Transport == Session {
		c.SessionID = r.Exchange.Response.Header.Get("Mcp-Session-Id")
	}
	c.Info = Info{Name: res.ServerInfo.Name, Version: res.ServerInfo.Version, Instructions: res.Instructions,
		Capabilities: res.Capabilities, Versions: []string{res.ProtocolVersion}}
	c.Hello = r.Exchange
	_ = c.Notify(ctx, "notifications/initialized", nil)
	return nil
}

// params adds the stateless revision's _meta to a request's params.
func (c *Client) params(params map[string]any) map[string]any {
	if c.Transport != Modern {
		return params
	}
	out := map[string]any{}
	for k, v := range params {
		out[k] = v
	}
	meta, _ := out["_meta"].(map[string]any)
	if meta == nil {
		meta = map[string]any{}
	}
	meta[metaVersion] = c.Version
	meta[metaCapabilities] = map[string]any{}
	meta[metaClientInfo] = map[string]any{"name": "yawast", "version": "1"}
	out["_meta"] = meta
	return out
}

// Body is the JSON of a request: a notification when id is 0.
func (c *Client) Body(id int64, method string, params map[string]any) []byte {
	msg := map[string]any{"jsonrpc": "2.0", "method": method}
	if id != 0 {
		msg["id"] = id
	}
	if p := c.params(params); p != nil {
		msg["params"] = p
	}
	b, _ := json.Marshal(msg)
	return b
}

// Headers are a request's headers: the content types, the protocol version,
// the session, the stateless revision's Mcp-Method and Mcp-Name, and the
// client's own.
func (c *Client) Headers(method string, params map[string]any) http.Header {
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Set("Accept", "application/json, text/event-stream")
	if c.Version != "" && c.Version >= "2025-06-18" && method != "initialize" {
		h.Set("MCP-Protocol-Version", c.Version)
	}
	if c.SessionID != "" {
		h.Set("Mcp-Session-Id", c.SessionID)
	}
	if c.Transport == Modern {
		h.Set("Mcp-Method", method)
		if name := NameOf(method, params); name != "" {
			h.Set("Mcp-Name", name)
		}
	}
	for k, vs := range c.Header {
		h[k] = append([]string(nil), vs...)
	}
	return h
}

// NameOf is what Mcp-Name names for a request: the tool, prompt, or
// resource.
func NameOf(method string, params map[string]any) string {
	switch method {
	case "tools/call", "prompts/get":
		s, _ := params["name"].(string)
		return s
	case "resources/read":
		s, _ := params["uri"].(string)
		return s
	}
	return ""
}

// NewRequest builds a request for method, which a check may change (its
// headers, its body) before Send.
func (c *Client) NewRequest(ctx context.Context, method string, params map[string]any) (*http.Request, int64, error) {
	id := c.nextID.Add(1)
	req, err := http.NewRequestWithContext(c.ctx(ctx), http.MethodPost, c.Endpoint.String(), bytes.NewReader(c.Body(id, method, params)))
	if err != nil {
		return nil, 0, err
	}
	req.Header = c.Headers(method, params)
	return req, id, nil
}

// Call sends a request and waits for its reply.
func (c *Client) Call(ctx context.Context, method string, params map[string]any) (*Reply, error) {
	req, id, err := c.NewRequest(ctx, method, params)
	if err != nil {
		return nil, err
	}
	return c.Send(req, id)
}

// Notify sends a notification (no reply is expected).
func (c *Client) Notify(ctx context.Context, method string, params map[string]any) error {
	req, err := http.NewRequestWithContext(c.ctx(ctx), http.MethodPost, c.Endpoint.String(), bytes.NewReader(c.Body(0, method, params)))
	if err != nil {
		return err
	}
	req.Header = c.Headers(method, params)
	_, err = c.http.Do(req)
	return err
}

// Send sends req (from NewRequest) and returns the reply with the given id.
// A 401 or 403 is an *AuthError; another answer that holds no JSON-RPC
// reply is ErrNotMCP, with the exchange in the Reply.
func (c *Client) Send(req *http.Request, id int64) (*Reply, error) {
	var wait <-chan message
	if c.Transport == SSE && c.sse != nil {
		wait = c.sse.expect(id)
		defer c.sse.forget(id)
	}
	ex, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	switch ex.Response.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return &Reply{Exchange: ex}, &AuthError{Exchange: ex}
	}
	if _, inline := FindReply(ex.Body, id); wait != nil && ex.Response.StatusCode < 300 && !inline {
		// Accepted ("Accepted", or nothing): the reply comes on the stream.
		select {
		case m := <-wait:
			return &Reply{Result: m.Result, Error: m.Error, Exchange: ex}, nil
		case <-time.After(15 * time.Second):
			return &Reply{Exchange: ex}, ErrNotMCP
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
	}
	m, ok := FindReply(ex.Body, id)
	if !ok {
		return &Reply{Exchange: ex}, ErrNotMCP
	}
	return &Reply{Result: m.Result, Error: m.Error, Exchange: ex}, nil
}

// message is a JSON-RPC message.
type message struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Result json.RawMessage `json:"result"`
	Error  *RPCError       `json:"error"`
}

func (m message) idIs(id int64) bool {
	return strings.TrimSpace(string(m.ID)) == fmt.Sprint(id) || strings.Trim(string(m.ID), `"`) == fmt.Sprint(id)
}

// FindReply finds the reply to id in a response body: JSON (an object, or a
// batch), or server-sent events whose data are JSON.
func FindReply(body []byte, id int64) (message, bool) {
	var msgs []message
	t := bytes.TrimSpace(body)
	switch {
	case len(t) > 0 && t[0] == '{':
		var m message
		if json.Unmarshal(t, &m) == nil {
			msgs = append(msgs, m)
		}
	case len(t) > 0 && t[0] == '[':
		_ = json.Unmarshal(t, &msgs)
	default:
		for _, ev := range parseEvents(string(body)) {
			var m message
			if json.Unmarshal([]byte(ev.data), &m) == nil {
				msgs = append(msgs, m)
			}
		}
	}
	for _, m := range msgs {
		if m.Method == "" && (m.Result != nil || m.Error != nil) && (m.idIs(id) || id == 0) {
			return m, true
		}
	}
	// A server that answers with an error but no id (a parse error, -32700).
	for _, m := range msgs {
		if m.Method == "" && m.Error != nil && len(m.ID) == 0 || string(m.ID) == "null" && m.Error != nil {
			return m, true
		}
	}
	return message{}, false
}

// Close ends the session (DELETE) or the stream.
func (c *Client) Close(ctx context.Context) {
	switch {
	case c.Transport == Session && c.SessionID != "":
		_, _ = c.Delete(ctx)
	case c.sse != nil:
		c.sse.close()
	}
}

// Delete asks the server to end the session, and returns its answer.
func (c *Client) Delete(ctx context.Context) (*httpx.Exchange, error) {
	req, err := http.NewRequestWithContext(c.ctx(ctx), http.MethodDelete, c.Endpoint.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header = c.Headers("", nil)
	req.Header.Del("Content-Type")
	return c.http.Do(req)
}

// sseConn reads a server's event stream, handing each reply to whoever
// waits for its id.
type sseConn struct {
	mu      sync.Mutex
	waiting map[string]chan message
	body    interface{ Close() error }
	done    chan struct{}
}

func (s *sseConn) expect(id int64) <-chan message {
	ch := make(chan message, 1)
	s.mu.Lock()
	s.waiting[fmt.Sprint(id)] = ch
	s.mu.Unlock()
	return ch
}

func (s *sseConn) forget(id int64) {
	s.mu.Lock()
	delete(s.waiting, fmt.Sprint(id))
	s.mu.Unlock()
}

func (s *sseConn) deliver(m message) {
	key := strings.Trim(strings.TrimSpace(string(m.ID)), `"`)
	s.mu.Lock()
	ch := s.waiting[key]
	s.mu.Unlock()
	if ch != nil {
		select {
		case ch <- m:
		default:
		}
	}
}

func (s *sseConn) close() {
	select {
	case <-s.done:
	default:
		close(s.done)
		_ = s.body.Close()
	}
}
