package tlscheck

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/tlsx/tlsxtest"
)

// TestVulnsNotOnGoServer runs every probe against Go's server, with RSA key
// exchange and CBC suites enabled so each one applies: none may report.
// The vulnerable cases are tested in internal/tlsprobe.
func TestVulnsNotOnGoServer(t *testing.T) {
	target := goServer(t, &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{
		tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, //nolint:gosec // legacy suites on purpose
	}})
	rep := enginetest.Run(t, target, engine.Safe, Heartbleed{}, CCSInjection{}, Ticketbleed{}, ROBOT{}, PaddingOracle{}, Opossum{})
	if len(rep.Findings) != 0 {
		t.Errorf("findings:\n%s", rules(rep))
	}
	for _, c := range rep.Checks {
		if len(c.Notes) > 0 {
			t.Errorf("%s notes: %v", c.ID, c.Notes)
		}
	}
}

func TestALPACAOnGoServer(t *testing.T) {
	// Go's server rejects unknown ALPN protocols when it has any configured
	// (httptest configures http/1.1), and accepts everything without.
	strict := goServer(t, &tls.Config{MinVersion: tls.VersionTLS12})
	if rep := enginetest.Run(t, strict, engine.Safe, ALPACA{}); len(rep.Findings) != 0 {
		t.Errorf("strict ALPN:\n%s", rules(rep))
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); _ = c.Close() }()
		}
	}()
	rep := enginetest.Run(t, "https://"+ln.Addr().String()+"/", engine.Safe, ALPACA{})
	if f := enginetest.Find(rep, ruleALPACA); len(f) != 1 {
		t.Errorf("lax server:\n%s", rules(rep))
	}
}

func TestOpossum(t *testing.T) {
	for _, upgrades := range []bool{false, true} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if upgrades && strings.HasPrefix(r.Header.Get("Upgrade"), "TLS/") {
				w.Header().Set("Upgrade", "TLS/1.0, HTTP/1.1")
				w.Header().Set("Connection", "Upgrade")
				w.WriteHeader(http.StatusSwitchingProtocols)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, Opossum{})
		if got := len(enginetest.Find(rep, ruleOpossum)); got != map[bool]int{false: 0, true: 1}[upgrades] {
			t.Errorf("upgrades %v: %s", upgrades, rules(rep))
		}
		srv.Close()
	}
}

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	root := tlsxtest.NewRoot(t, "Test Root")
	key := tlsxtest.Key(t)
	leaf, _ := root.Issue(t, tlsxtest.Template("alpaca.test"), key)
	return tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}
}
