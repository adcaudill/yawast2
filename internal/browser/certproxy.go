package browser

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

// certProxy is a local proxy the browser goes through when the scan has a
// client certificate (mutual TLS): Chrome takes client certificates only
// from the system's store, so for the hosts the certificate is for, the
// proxy answers the browser's TLS itself (the browser ignores certificate
// errors) and makes the connection onward with the certificate. Other
// hosts' connections pass through untouched.
type certProxy struct {
	ln       net.Listener
	srv      *http.Server
	forHost  func(host string) bool
	upstream *url.URL // the scan's own proxy, if any
	tr       *http.Transport
	key      *ecdsa.PrivateKey
	leaves   sync.Map // host -> *tls.Certificate
}

func startCertProxy(cert *tls.Certificate, forHost func(string) bool, upstream *url.URL) (*certProxy, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &certProxy{ln: ln, forHost: forHost, upstream: upstream, key: key}
	p.tr = &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // as the scan's own client: misconfigured hosts must be reachable
			// Presented whatever authorities the server names (Go would
			// otherwise send nothing for a certificate that doesn't match).
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert, nil },
			Renegotiation:        tls.RenegotiateOnceAsClient,
		},
		Proxy:               http.ProxyURL(upstream),
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     30 * time.Second,
	}
	if upstream == nil {
		p.tr.Proxy = nil
	}
	p.srv = &http.Server{Handler: p, ReadHeaderTimeout: 30 * time.Second}
	go func() { _ = p.srv.Serve(ln) }()
	return p, nil
}

func (p *certProxy) URL() string { return "http://" + p.ln.Addr().String() }

func (p *certProxy) Close() {
	_ = p.srv.Close()
	p.tr.CloseIdleConnections()
}

func (p *certProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		// A cleartext request (an absolute URL): no TLS, no certificate.
		rp := &httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) { pr.Out.URL = r.URL; pr.Out.Host = r.Host },
			Transport: p.tr}
		rp.ServeHTTP(w, r)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "no hijacking", http.StatusInternalServerError)
		return
	}
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		http.Error(w, "bad CONNECT", http.StatusBadRequest)
		return
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	if !p.forHost(strings.ToLower(host)) {
		p.tunnel(conn, r.Host)
		return
	}
	_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	tc := tls.Server(conn, &tls.Config{
		MinVersion:     tls.VersionTLS12,
		NextProtos:     []string{"http/1.1"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return p.leaf(host) },
	})
	target := r.Host
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme, pr.Out.URL.Host = "https", target
			pr.Out.Host = pr.In.Host
		},
		Transport: p.tr,
		ErrorLog:  nil,
	}
	srv := &http.Server{Handler: rp, ReadHeaderTimeout: 30 * time.Second}
	_ = srv.Serve(&oneConn{conn: tc})
}

// tunnel joins the browser's connection to addr, as a proxy does for a
// host the certificate isn't for.
func (p *certProxy) tunnel(conn net.Conn, addr string) {
	defer conn.Close()
	up, err := p.dial(addr)
	if err != nil {
		_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	defer up.Close()
	_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, conn); done <- struct{}{} }()
	go func() { _, _ = io.Copy(conn, up); done <- struct{}{} }()
	<-done
}

// dial connects to addr, through the scan's proxy if it has one.
func (p *certProxy) dial(addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 15 * time.Second}
	if p.upstream == nil {
		return d.Dial("tcp", addr)
	}
	switch p.upstream.Scheme {
	case "socks5", "socks5h":
		var auth *proxy.Auth
		if u := p.upstream.User; u != nil {
			pw, _ := u.Password()
			auth = &proxy.Auth{User: u.Username(), Password: pw}
		}
		sd, err := proxy.SOCKS5("tcp", p.upstream.Host, auth, d)
		if err != nil {
			return nil, err
		}
		return sd.(proxy.ContextDialer).DialContext(context.Background(), "tcp", addr)
	}
	conn, err := d.Dial("tcp", p.upstream.Host)
	if err != nil {
		return nil, err
	}
	req := "CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\n"
	if u := p.upstream.User; u != nil {
		pw, _ := u.Password()
		req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(u.Username()+":"+pw)) + "\r\n"
	}
	if _, err := conn.Write([]byte(req + "\r\n")); err != nil {
		_ = conn.Close()
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect}) // a CONNECT's answer has no body
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy refused CONNECT %s", addr)
	}
	return conn, nil
}

// leaf is the certificate the proxy shows the browser for host (the
// browser ignores certificate errors, so self-signed serves).
func (p *certProxy) leaf(host string) (*tls.Certificate, error) {
	if c, ok := p.leaves.Load(host); ok {
		return c.(*tls.Certificate), nil
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host, Organization: []string{"yawast client-certificate proxy"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &p.key.PublicKey, p.key)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: p.key}
	p.leaves.Store(host, c)
	return c, nil
}

// oneConn is a listener of a single connection: the browser's tunnel,
// served as HTTP until it closes.
type oneConn struct {
	conn net.Conn
	once sync.Once
	done chan struct{}
	mu   sync.Mutex
}

func (l *oneConn) Accept() (net.Conn, error) {
	l.mu.Lock()
	if l.done == nil {
		l.done = make(chan struct{})
	}
	done := l.done
	l.mu.Unlock()
	var c net.Conn
	l.once.Do(func() { c = &closeNotify{Conn: l.conn, done: done} })
	if c != nil {
		return c, nil
	}
	<-done
	return nil, errors.New("closed")
}

func (l *oneConn) Close() error   { return nil }
func (l *oneConn) Addr() net.Addr { return l.conn.LocalAddr() }

// closeNotify ends the listener when its connection closes.
type closeNotify struct {
	net.Conn
	done chan struct{}
	once sync.Once
}

func (c *closeNotify) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}
