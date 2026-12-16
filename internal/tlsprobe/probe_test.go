package tlsprobe_test

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/adcaudill/yawast2/internal/tlsprobe"
	"github.com/adcaudill/yawast2/internal/tlsprobe/probetest"
)

func scan(t *testing.T, addr string) (*tlsprobe.Result, *tlsprobe.Registry) {
	t.Helper()
	p, err := tlsprobe.New(func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "tcp", addr) }, "")
	if err != nil {
		t.Fatal(err)
	}
	res, err := p.Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	reg, _ := tlsprobe.Default()
	return res, reg
}

func names(reg *tlsprobe.Registry, ids []uint16, group bool) string {
	return probetest.Names(ids, func(id uint16) string {
		if group {
			return reg.Group(id).Name
		}
		return reg.SuiteName(id)
	})
}

// TestAgainstGoServer checks the prober against a real TLS stack.
func TestAgainstGoServer(t *testing.T) {
	t.Parallel()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS10, CipherSuites: []uint16{
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, //nolint:gosec // legacy suites on purpose
		tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	}, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}}
	srv.StartTLS()
	defer srv.Close()
	res, reg := scan(t, srv.Listener.Addr().String())

	if want := []uint16{tlsprobe.TLS10, tlsprobe.TLS11, tlsprobe.TLS12, tlsprobe.TLS13}; !slices.Equal(res.Versions, want) {
		t.Errorf("versions %v", res.Versions)
	}
	if got := names(reg, res.Suites[tlsprobe.TLS12], false); got != "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, "+
		"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TLS_RSA_WITH_AES_128_CBC_SHA, TLS_RSA_WITH_3DES_EDE_CBC_SHA, TLS_ECDHE_RSA_WITH_RC4_128_SHA" ||
		!res.ServerOrder[tlsprobe.TLS12] {
		t.Errorf("TLS 1.2 suites (server order %v): %s", res.ServerOrder[tlsprobe.TLS12], got)
	}
	if got := names(reg, res.Suites[tlsprobe.TLS10], false); got != "TLS_RSA_WITH_AES_128_CBC_SHA, TLS_RSA_WITH_3DES_EDE_CBC_SHA, TLS_ECDHE_RSA_WITH_RC4_128_SHA" {
		t.Errorf("TLS 1.0 suites: %s", got)
	}
	if len(res.Suites[tlsprobe.TLS13]) != 3 {
		t.Errorf("TLS 1.3 suites: %s", names(reg, res.Suites[tlsprobe.TLS13], false))
	}
	if got := names(reg, res.Groups13, true); got != "X25519MLKEM768, x25519, secp256r1" {
		t.Errorf("TLS 1.3 groups: %s", got)
	}
	if res.Sentinel == nil || !*res.Sentinel || res.ECDHReuse == nil || *res.ECDHReuse {
		t.Errorf("sentinel %v, ECDH reuse %v", res.Sentinel, res.ECDHReuse)
	}
	// Go's server refuses to sign with MD5 or SHA-1, whatever the client offers.
	if res.SSLv2 || len(res.Intolerance)+len(res.Unknown) != 0 || res.DH != nil || res.MD5SigAlg != 0 || res.SHA1SigAlg != 0 || res.WeakChosen {
		t.Errorf("unexpected: %+v", res)
	}
}

// TestLegacyServer checks what no modern library serves.
func TestLegacyServer(t *testing.T) {
	t.Parallel()
	oakley2 := tlsprobe.KnownPrimes()[1]
	srv := probetest.Start(t, probetest.Config{
		SSLv2: []uint32{0x010080, 0x020080},
		Suites: map[uint16][]uint16{
			tlsprobe.SSL30: {0x0004, 0x0003},         // RC4, export RC4
			tlsprobe.TLS10: {0x0033, 0x0016, 0x0003}, // DHE AES, DHE 3DES, export
			tlsprobe.TLS12: {0xC013, 0x0033, 0x0001}, // ECDHE, DHE, NULL
			tlsprobe.TLS13: {0x1301},
		},
		ServerOrder:      true,
		Groups13:         []uint16{29},
		Curves:           []uint16{19, 23}, // secp192r1 first
		Explicit:         true,
		DHPrime:          oakley2.P,
		ReuseDH:          true,
		SigAlgs:          []uint16{0x0201, 0x0401}, // SHA-1 still allowed
		NoSentinel:       true,
		GreaseIntolerant: true,
	})
	res, reg := scan(t, srv.Addr)
	if !res.SSLv2 || len(res.SSLv2Ciphers) != 2 {
		t.Errorf("SSL 2.0: %v %v", res.SSLv2, res.SSLv2Ciphers)
	}
	if want := []uint16{tlsprobe.SSL30, tlsprobe.TLS10, tlsprobe.TLS12, tlsprobe.TLS13}; !slices.Equal(res.Versions, want) {
		t.Errorf("versions %v", res.Versions)
	}
	if got := names(reg, res.Suites[tlsprobe.SSL30], false); got != "TLS_RSA_WITH_RC4_128_MD5, TLS_RSA_EXPORT_WITH_RC4_40_MD5" {
		t.Errorf("SSL 3.0 suites: %s", got)
	}
	if got := names(reg, res.Groups12, true); got != "secp192r1, secp256r1" || !res.ExplicitCurves {
		t.Errorf("curves %s, explicit %v", got, res.ExplicitCurves)
	}
	if res.DH == nil || res.DH.Bits != 1024 || res.DH.Known == nil || !res.DH.Reused {
		t.Errorf("DH: %+v", res.DH)
	}
	if res.MD5SigAlg != 0 || reg.SigSchemeName(res.SHA1SigAlg) != "rsa_pkcs1_sha1" {
		t.Errorf("weak signature algorithms: MD5 %x, SHA-1 %x", res.MD5SigAlg, res.SHA1SigAlg)
	}
	if res.WeakChosen {
		t.Error("no strong TLS 1.2 suite, so no weaker one can be chosen over it")
	}
	if res.Sentinel == nil || *res.Sentinel {
		t.Errorf("sentinel: %v", res.Sentinel)
	}
	if len(res.Intolerance) != 1 || res.Intolerance[0] != "GREASE values (RFC 8701)" {
		t.Errorf("intolerance: %v", res.Intolerance)
	}
}

// TestWeakChosen distinguishes servers that follow the client's order across
// strength levels from those that keep strong suites first.
func TestWeakChosen(t *testing.T) {
	t.Parallel()
	for _, serverOrder := range []bool{false, true} {
		srv := probetest.Start(t, probetest.Config{
			Suites:      map[uint16][]uint16{tlsprobe.TLS12: {0xC02F, 0xC013}}, // ECDHE AES-GCM, then ECDHE AES-CBC
			ServerOrder: serverOrder,
			Curves:      []uint16{23},
		})
		res, _ := scan(t, srv.Addr)
		if res.WeakChosen == serverOrder {
			t.Errorf("server order %v: weak chosen %v", serverOrder, res.WeakChosen)
		}
	}
}

// TestChain reads the certificate a server serves from the handshake, by
// the key type of the suites offered.
func TestChain(t *testing.T) {
	t.Parallel()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{MaxVersion: tls.VersionTLS12} //nolint:gosec // TLS 1.2, where the Certificate message is in the clear
	srv.StartTLS()
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	p, err := tlsprobe.New(func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "tcp", addr) }, "")
	if err != nil {
		t.Fatal(err)
	}
	ders, v := p.Chain(context.Background(), "RSA")
	if len(ders) == 0 || v != tlsprobe.TLS12 || !slices.Equal(ders[0], srv.Certificate().Raw) {
		t.Errorf("RSA chain: %d certificates, version %x", len(ders), v)
	}
	if ders, _ := p.Chain(context.Background(), "ECDSA"); ders != nil {
		t.Errorf("an ECDSA chain from an RSA-only server: %d certificates", len(ders))
	}
}

// TestIntoleranceCases: each intolerance testssl.sh tests for is found and
// named, alone, for TLS 1.2 and TLS 1.3 servers.
func TestIntoleranceCases(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		cfg  probetest.Config
	}{
		{"a ClientHello of 256 to 511 bytes", probetest.Config{MediumIntolerant: true}},
		{"more than 128 cipher suites", probetest.Config{ManySuitesIntolerant: true}},
		{"an empty last extension", probetest.Config{EmptyLastIntolerant: true}},
	} {
		for _, v := range []uint16{tlsprobe.TLS12, tlsprobe.TLS13} {
			cfg := c.cfg
			cfg.Suites = map[uint16][]uint16{tlsprobe.TLS12: {0xC02F}}
			cfg.Curves = []uint16{23}
			if v == tlsprobe.TLS13 {
				cfg.Suites[tlsprobe.TLS13] = []uint16{0x1301}
				cfg.Groups13 = []uint16{29}
			}
			srv := probetest.Start(t, cfg)
			res, err := prober(t, srv.Addr).Scan(context.Background())
			if err != nil || len(res.Intolerance) != 1 || res.Intolerance[0] != c.name {
				t.Errorf("%s (%04x): %v, %v", c.name, v, res.Intolerance, err)
			}
		}
	}
}
