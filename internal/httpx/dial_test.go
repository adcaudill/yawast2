package httpx

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/internal/httpx/httpxtest"
)

// hostEcho reports the Host the server received and the request protocol.
func hostEcho() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "host="+r.Host+" proto="+r.Proto)
	})
}

// socksProxy is a minimal SOCKS5 server (CONNECT only) that records the
// destinations requested and the credentials offered.
type socksProxy struct {
	ln    net.Listener
	mu    sync.Mutex
	dests []string
	users []string
}

func newSOCKSProxy(t *testing.T) *socksProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &socksProxy{ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.serve(c)
		}
	}()
	return p
}

func (p *socksProxy) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	buf := make([]byte, 512)
	read := func(n int) []byte {
		if _, err := io.ReadFull(c, buf[:n]); err != nil {
			return nil
		}
		return buf[:n]
	}
	h := read(2) // version, method count
	if h == nil || h[0] != 5 {
		return
	}
	methods := string(read(int(h[1])))
	user := ""
	if strings.ContainsRune(methods, 2) {
		_, _ = c.Write([]byte{5, 2})
		v := read(2) // subnegotiation version, username length
		if v == nil {
			return
		}
		user = string(read(int(v[1])))
		pl := read(1)
		_ = read(int(pl[0]))
		_, _ = c.Write([]byte{1, 0})
	} else {
		_, _ = c.Write([]byte{5, 0})
	}
	req := read(4) // version, command, reserved, address type
	if req == nil || req[1] != 1 {
		return
	}
	var host string
	switch req[3] {
	case 1:
		host = net.IP(append([]byte(nil), read(4)...)).String()
	case 3:
		l := read(1)
		host = string(read(int(l[0])))
	default:
		return
	}
	port := binary.BigEndian.Uint16(read(2))
	dest := net.JoinHostPort(host, strconv.Itoa(int(port)))
	p.mu.Lock()
	p.dests = append(p.dests, dest)
	p.users = append(p.users, user)
	p.mu.Unlock()
	upstream, err := net.Dial("tcp", dest)
	if err != nil {
		_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	httpxtest.Splice(c, c, upstream)
}

func rawClient(t *testing.T, proxy string) *Client {
	t.Helper()
	opts := DefaultOptions()
	opts.Proxy = proxy
	c, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func rawGet(t *testing.T, c *Client, target string) *Exchange {
	t.Helper()
	u, _ := url.Parse(target)
	ex, err := c.Raw(context.Background(), u, http.MethodGet, "/x")
	if err != nil {
		t.Fatalf("Raw(%s): %v", target, err)
	}
	if got := string(ex.Body); got != "host= proto=HTTP/1.0" {
		t.Errorf("target received %q; want an HTTP/1.0 request without Host", got)
	}
	return ex
}

func TestRawDirect(t *testing.T) {
	t.Parallel()
	for _, srv := range []*httptest.Server{httptest.NewServer(hostEcho()), httptest.NewTLSServer(hostEcho())} {
		rawGet(t, rawClient(t, ""), srv.URL)
		srv.Close()
	}
}

func TestRawThroughHTTPProxy(t *testing.T) {
	t.Parallel()
	plain := httptest.NewServer(hostEcho())
	defer plain.Close()
	secure := httptest.NewTLSServer(hostEcho())
	defer secure.Close()
	p := httpxtest.NewProxy()
	defer p.Close()

	pu, _ := url.Parse(p.URL)
	pu.User = url.UserPassword("burp", "s3cret")
	c := rawClient(t, pu.String())
	rawGet(t, c, plain.URL)
	rawGet(t, c, secure.URL)

	want := []string{strings.TrimPrefix(plain.URL, "http://"), strings.TrimPrefix(secure.URL, "https://")}
	if strings.Join(p.Tunnels(), " ") != strings.Join(want, " ") {
		t.Errorf("tunnels = %v, want %v", p.Tunnels(), want)
	}
	if p.Auth()[0] != "Basic YnVycDpzM2NyZXQ=" {
		t.Errorf("Proxy-Authorization = %q", p.Auth()[0])
	}
	if c.RequestCount() != 2 {
		t.Errorf("RequestCount = %d, want 2", c.RequestCount())
	}
}

func TestRawThroughHTTPSProxy(t *testing.T) {
	t.Parallel()
	target := httptest.NewServer(hostEcho())
	defer target.Close()
	p := httpxtest.NewTLSProxy()
	defer p.Close()
	rawGet(t, rawClient(t, p.URL), target.URL)
	if len(p.Tunnels()) != 1 {
		t.Errorf("tunnels = %v", p.Tunnels())
	}
}

func TestRawThroughSOCKSProxy(t *testing.T) {
	t.Parallel()
	target := httptest.NewTLSServer(hostEcho())
	defer target.Close()
	p := newSOCKSProxy(t)
	rawGet(t, rawClient(t, "socks5://scan:pw@"+p.ln.Addr().String()), target.URL)
	if len(p.dests) != 1 || p.dests[0] != strings.TrimPrefix(target.URL, "https://") || p.users[0] != "scan" {
		t.Errorf("dests = %v, users = %v", p.dests, p.users)
	}
}

func TestRawProxyRefusesConnect(t *testing.T) {
	t.Parallel()
	target := httptest.NewServer(hostEcho())
	defer target.Close()
	p := httpxtest.NewProxy()
	p.Refuse = true
	defer p.Close()
	u, _ := url.Parse(target.URL)
	_, err := rawClient(t, p.URL).Raw(context.Background(), u, http.MethodGet, "/")
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("err = %v, want the proxy's refusal", err)
	}
}

func TestNewRejectsUnsupportedProxy(t *testing.T) {
	t.Parallel()
	for _, p := range []string{"ftp://127.0.0.1:21", "127.0.0.1:8080", "http://"} {
		opts := DefaultOptions()
		opts.Proxy = p
		if _, err := New(opts); err == nil {
			t.Errorf("New(proxy=%q) succeeded", p)
		}
	}
}
