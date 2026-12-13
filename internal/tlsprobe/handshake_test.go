package tlsprobe_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/tlsprobe"
)

func goTLSServer(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

func prober(t *testing.T, addr string) *tlsprobe.Prober {
	t.Helper()
	p, err := tlsprobe.New(func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "tcp", addr) }, "")
	if err != nil {
		t.Fatal(err)
	}
	p.Timeout = 5 * time.Second
	return p
}

func ecdsaCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "probe.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"probe.test"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestHandshake12 completes TLS 1.0-1.2 handshakes with each kind of suite
// the prober supports, and checks tickets, resumption, and renegotiation
// against Go's server.
func TestHandshake12(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		version uint16
		suite   uint16
		curve   tls.CurveID
		ecdsa   bool
	}{
		{"TLS 1.0 ECDHE CBC-SHA", tls.VersionTLS10, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, tls.X25519, false},
		{"TLS 1.1 RSA CBC-SHA", tls.VersionTLS11, tls.TLS_RSA_WITH_AES_256_CBC_SHA, tls.X25519, false},
		{"TLS 1.2 ECDHE GCM", tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.CurveP256, false},
		{"TLS 1.2 ECDHE GCM-SHA384", tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, tls.CurveP384, false},
		{"TLS 1.2 ECDHE CBC-SHA256", tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256, tls.X25519, false},
		{"TLS 1.2 RSA GCM", tls.VersionTLS12, tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.X25519, false},
		{"TLS 1.2 ECDSA GCM", tls.VersionTLS12, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.CurveP521, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := &tls.Config{MinVersion: c.version, MaxVersion: c.version, CipherSuites: []uint16{c.suite}, //nolint:gosec // legacy versions on purpose
				CurvePreferences: []tls.CurveID{c.curve}}
			if c.ecdsa {
				cfg.Certificates = []tls.Certificate{ecdsaCert(t)}
			}
			p := prober(t, goTLSServer(t, cfg))
			sess, err := p.Handshake12(context.Background(), tlsprobe.Hello{Version: tlsprobe.TLS12, EMS: true, SessionTicket: true})
			if err != nil {
				t.Fatal(err)
			}
			if sess.Version != c.version || sess.Suite != c.suite || !sess.EMS || !sess.SecureRenegotiation || sess.Ticket == nil {
				t.Errorf("session: version %x suite %x EMS %v secure renegotiation %v ticket %v",
					sess.Version, sess.Suite, sess.EMS, sess.SecureRenegotiation, sess.Ticket != nil)
			}
			if ok, err := sess.Renegotiate(); ok || err != nil {
				t.Errorf("Go's server refuses renegotiation; got %v, %v", ok, err)
			}
			sess.Close()
			if ok, err := p.Resumes(context.Background(), sess, true); !ok || err != nil {
				t.Errorf("ticket resumption: %v, %v", ok, err)
			}
			if ok, _ := p.Resumes(context.Background(), sess, false); ok {
				t.Error("Go's server does not resume by session ID")
			}
		})
	}
}

// TestHandshake13 completes TLS 1.3 handshakes, then resumes with a ticket.
func TestHandshake13(t *testing.T) {
	t.Parallel()
	for _, suite := range []uint16{0x1301, 0x1302} {
		p := prober(t, goTLSServer(t, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1"}}))
		sess, err := p.Handshake13(context.Background(), tlsprobe.Hello{Suites: []uint16{suite}, ALPN: []string{"http/1.1"}}, nil)
		if err != nil {
			t.Fatalf("suite %x: %v", suite, err)
		}
		sess.ReadTickets()
		sess.Close()
		if sess.Suite != suite || len(sess.Tickets) == 0 || sess.SigAlg == 0 || sess.Encrypted[16] == nil {
			t.Fatalf("suite %x: %+v", suite, sess)
		}
		res, err := p.Handshake13(context.Background(), tlsprobe.Hello{}, &sess.Tickets[0])
		if err != nil {
			t.Fatalf("resumption: %v", err)
		}
		res.Close()
		if !res.Resumed || res.EarlyData {
			t.Errorf("resumed %v, early data %v", res.Resumed, res.EarlyData)
		}
	}
}
