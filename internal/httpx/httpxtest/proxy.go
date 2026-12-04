// Package httpxtest provides test helpers for code that uses httpx.
package httpxtest

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
)

// Proxy is a minimal logging HTTP proxy, standing in for an intercepting
// proxy such as Burp in tests. It forwards absolute-form requests and opens
// CONNECT tunnels, recording both.
type Proxy struct {
	*httptest.Server
	// Refuse makes CONNECT fail with 403, as restrictive proxies do.
	Refuse bool

	mu        sync.Mutex
	tunnels   []string
	forwarded []string
	auth      []string
}

// NewProxy starts a Proxy; close it with Close.
func NewProxy() *Proxy {
	p := &Proxy{}
	p.Server = httptest.NewServer(http.HandlerFunc(p.serve))
	return p
}

// NewTLSProxy starts a Proxy that clients reach over TLS (an https:// proxy).
func NewTLSProxy() *Proxy {
	p := &Proxy{}
	p.Server = httptest.NewTLSServer(http.HandlerFunc(p.serve))
	return p
}

// Tunnels returns the host:port of each CONNECT request, in order.
func (p *Proxy) Tunnels() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.tunnels...)
}

// Forwarded returns the URL of each forwarded (non-CONNECT) request.
func (p *Proxy) Forwarded() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.forwarded...)
}

// Auth returns the Proxy-Authorization header of each request.
func (p *Proxy) Auth() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.auth...)
}

func (p *Proxy) serve(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.auth = append(p.auth, r.Header.Get("Proxy-Authorization"))
	if r.Method == http.MethodConnect {
		p.tunnels = append(p.tunnels, r.Host)
	} else {
		p.forwarded = append(p.forwarded, r.URL.String())
	}
	p.mu.Unlock()

	if r.Method != http.MethodConnect {
		p.forward(w, r)
		return
	}
	if p.Refuse {
		http.Error(w, "blocked by policy", http.StatusForbidden)
		return
	}
	upstream, err := net.Dial("tcp", r.Host) //nolint:gosec // a test proxy connects where it is asked
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		_ = upstream.Close()
		return
	}
	_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
	Splice(conn, brw.Reader, upstream)
}

func (p *Proxy) forward(w http.ResponseWriter, r *http.Request) {
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.Header.Del("Proxy-Authorization")
	out.Header.Del("Proxy-Connection")
	resp, err := http.DefaultTransport.RoundTrip(out)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	for k, vs := range resp.Header {
		w.Header()[k] = vs
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// Splice copies between a client and upstream connection until either side
// finishes, then closes both. clientR reads from the client (it may hold
// bytes already buffered from it).
func Splice(client net.Conn, clientR io.Reader, upstream net.Conn) {
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upstream, clientR); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, upstream); done <- struct{}{} }()
	<-done
	_ = client.Close()
	_ = upstream.Close()
}
