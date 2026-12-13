package tlsprobe_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/tlsprobe"
	"github.com/adcaudill/yawast2/internal/tlsprobe/probetest"
)

func is(b *bool) string {
	if b == nil {
		return "unchecked"
	}
	return fmt.Sprint(*b)
}

// summary renders Features compactly for comparisons.
func summary(f *tlsprobe.Features) string {
	return fmt.Sprintf("compression=%s secure_reneg=%s client_reneg=%s ems=%s heartbeat=%s npn=%s%v scsv=%s alpn=%v "+
		"id_resumption=%s ticket=%s ticket_resumption=%s tickets13=%s resumption13=%s early_data=%s pkcs1_13=%x",
		is(f.Compression), is(f.SecureRenegotiation), is(f.ClientRenegotiation), is(f.EMS), is(f.Heartbeat), is(f.NPN),
		f.NPNProtocols, is(f.FallbackSCSV), f.ALPN, is(f.SessionIDResumption), is(f.TicketIssued), is(f.TicketResumption),
		is(f.Tickets13), is(f.Resumption13), is(f.EarlyData), f.PKCS1SigAlg13)
}

func TestFeaturesGoServer(t *testing.T) {
	t.Parallel()
	p := prober(t, goTLSServer(t, &tls.Config{MinVersion: tls.VersionTLS11, NextProtos: []string{"h2", "http/1.1"}})) //nolint:gosec // TLS 1.1 for the fallback test
	f := p.Features(context.Background(), p.Versions(context.Background()))
	want := "compression=false secure_reneg=true client_reneg=false ems=true heartbeat=false npn=false[] scsv=true " +
		"alpn=[h2 http/1.1] id_resumption=false ticket=true ticket_resumption=true tickets13=true resumption13=true " +
		"early_data=unchecked pkcs1_13=0"
	if got := summary(f); got != want || len(f.Unknown) > 0 || f.Legacy != tlsprobe.TLS12 {
		t.Errorf("got  %s\nwant %s\nunknown %v", got, want, f.Unknown)
	}
}

func TestFeaturesLegacyServer(t *testing.T) {
	t.Parallel()
	srv := probetest.Start(t, probetest.Config{
		Suites:      map[uint16][]uint16{tlsprobe.TLS10: {0x002F}, tlsprobe.TLS12: {0x002F}},
		Compression: true, Heartbeat: true, NoSecureRenegotiation: true, IgnoreSCSV: true,
		NPN: []string{"spdy/3", "http/1.1"}, ALPN: []string{"http/1.1"},
	})
	p := prober(t, srv.Addr)
	res := p.Versions(context.Background())
	f := p.Features(context.Background(), res)
	// The fake server sends only its first flight, so the session checks
	// cannot run.
	want := "compression=true secure_reneg=false client_reneg=unchecked ems=false heartbeat=true npn=true[spdy/3 http/1.1] " +
		"scsv=false alpn=[http/1.1] id_resumption=unchecked ticket=unchecked ticket_resumption=unchecked tickets13=unchecked " +
		"resumption13=unchecked early_data=unchecked pkcs1_13=0"
	if got := summary(f); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if len(f.Unknown) != 1 || !strings.Contains(f.Unknown[0], "renegotiation and resumption") {
		t.Errorf("unknown: %v", f.Unknown)
	}
}

// openSSLServer runs `openssl s_server` with an RSA certificate, skipping
// the test when OpenSSL 3 or later is not installed.
func openSSLServer(t *testing.T, args ...string) string {
	t.Helper()
	bin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed")
	}
	out, err := exec.Command(bin, "version").Output() //nolint:gosec // the openssl found in PATH
	if err != nil || (!strings.HasPrefix(string(out), "OpenSSL 3") && !strings.HasPrefix(string(out), "OpenSSL 4")) {
		t.Skipf("needs OpenSSL 3 or later: %s", out)
	}
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "probe.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"probe.test"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyFile, certFile := filepath.Join(dir, "key.pem"), filepath.Join(dir, "cert.pem")
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600)
	_ = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	cmd := exec.Command(bin, append([]string{"s_server", "-quiet", "-key", keyFile, "-cert", certFile, "-accept", addr, "-www"}, args...)...) //nolint:gosec // test fixture
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	for range 50 {
		if c, err := net.Dial("tcp", addr); err == nil {
			_ = c.Close()
			return addr
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("s_server did not start")
	return ""
}

func TestFeaturesOpenSSL(t *testing.T) {
	t.Parallel()
	t.Run("defaults", func(t *testing.T) {
		p := prober(t, openSSLServer(t))
		f := p.Features(context.Background(), p.Versions(context.Background()))
		t.Logf("%s", summary(f))
		if *f.ClientRenegotiation || !*f.SecureRenegotiation || !*f.EMS || !*f.TicketResumption || !*f.Resumption13 ||
			f.EarlyData != nil || len(f.Unknown) > 0 {
			t.Errorf("%s\nunknown %v", summary(f), f.Unknown)
		}
	})
	t.Run("renegotiation and early data", func(t *testing.T) {
		p := prober(t, openSSLServer(t, "-client_renegotiation", "-early_data", "-no_ticket"))
		f := p.Features(context.Background(), p.Versions(context.Background()))
		t.Logf("%s max early data %d", summary(f), f.MaxEarlyData)
		if !*f.ClientRenegotiation || !*f.SessionIDResumption || *f.TicketIssued || f.MaxEarlyData == 0 ||
			f.EarlyData == nil || !*f.EarlyData || len(f.Unknown) > 0 {
			t.Errorf("%s max early data %d\nunknown %v", summary(f), f.MaxEarlyData, f.Unknown)
		}
	})
	t.Run("DHE and PKCS#1 in TLS 1.3", func(t *testing.T) {
		p := prober(t, openSSLServer(t, "-cipher", "DHE-RSA-AES128-GCM-SHA256", "-sigalgs", "RSA+SHA256:rsa_pss_rsae_sha256"))
		sess, err := p.Handshake12(context.Background(), tlsprobe.Hello{Version: tlsprobe.TLS12})
		if err != nil {
			t.Fatal(err)
		}
		sess.Close()
		if sess.Suite != 0x009E {
			t.Errorf("suite %x", sess.Suite)
		}
		f := p.Features(context.Background(), p.Versions(context.Background()))
		if f.PKCS1SigAlg13 != 0 {
			t.Errorf("OpenSSL never signs TLS 1.3 handshakes with PKCS#1 v1.5; got %x", f.PKCS1SigAlg13)
		}
	})
}
