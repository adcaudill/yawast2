package tlscheck

import (
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/tlsprobe"
	"github.com/adcaudill/yawast2/internal/tlsprobe/probetest"
)

func goServer(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL + "/"
}

func TestModernConfiguration(t *testing.T) {
	target := goServer(t, &tls.Config{
		MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
	})
	rep := enginetest.Run(t, target, engine.Safe, Config{})
	if len(rep.Findings) != 0 {
		t.Errorf("findings on a modern configuration:\n%s", rules(rep))
	}
	if p := enginetest.Observations(rep, "tls.profile"); len(p) != 1 || p[0].Value != "intermediate" ||
		!strings.Contains(p[0].Data["not_modern"], "TLS 1.2 enabled") {
		t.Errorf("profile: %+v", p)
	}
	versions := map[string]int{}
	for _, o := range enginetest.Observations(rep, "tls.protocol") {
		versions[o.Value] = len(o.Items)
	}
	if versions["TLS 1.2"] != 3 || versions["TLS 1.3"] != 3 || len(versions) != 2 {
		t.Errorf("protocols: %v", versions)
	}
	if g := enginetest.Observations(rep, "tls.groups"); len(g) != 2 || g[1].Value != "TLS 1.3" || g[1].Items[0] != "X25519MLKEM768" {
		t.Errorf("groups: %+v", g)
	}
}

func TestLegacyConfiguration(t *testing.T) {
	srv := probetest.Start(t, probetest.Config{
		SSLv2: []uint32{0x010080},
		Suites: map[uint16][]uint16{
			tlsprobe.SSL30: {0x0004, 0x002F},
			tlsprobe.TLS10: {0x0016, 0x0003, 0x0009}, // DHE 3DES, export RC4, DES
			tlsprobe.TLS12: {0x002F, 0x0001, 0x0018}, // RSA AES-CBC, NULL, anonymous RC4
		},
		Curves:  []uint16{19},
		DHPrime: tlsprobe.KnownPrimes()[1].P, // Oakley group 2, 1024 bits
		ReuseDH: true,
	})
	rep := enginetest.Run(t, "https://"+srv.Addr+"/", engine.Safe, Config{})
	got := rules(rep)
	for _, want := range []string{ruleSSLv2, ruleDROWN, ruleSSLv3, rulePOODLE, ruleDeprecated + " TLS 1.0", ruleNoTLS13, ruleNullAnon, ruleExport,
		ruleDESRC2IDEA, ruleRC4Fallback, rule3DESFallback, ruleNoFS, ruleCBC, ruleNoAEAD, ruleDHWeak, ruleDHKnown, ruleDHReuse, ruleNoPQ} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in\n%s", want, got)
		}
	}
	// No client-order finding: TLS 1.2 has no strong suite to compare with.
	for _, unwanted := range []string{ruleNoModern, ruleDHBroken, ruleIntegrityOnly, ruleCCM8, ruleClientOrder} {
		if strings.Contains(got, unwanted) {
			t.Errorf("unexpected %s in\n%s", unwanted, got)
		}
	}
	// RC4 and 3DES are accepted, but every simulated client gets AES at
	// TLS 1.2: only the fallback rules.
	if f := enginetest.Find(rep, ruleRC4); len(f) != 0 {
		t.Errorf("RC4 finding when no client negotiates it: %+v", f)
	}
	if f := enginetest.Find(rep, rule3DES); len(f) != 0 {
		t.Errorf("3DES finding when no client negotiates it: %+v", f)
	}
	if f := enginetest.Find(rep, ruleRC4Fallback); len(f) != 1 || !strings.Contains(f[0].Evidence.Data["suites"], "TLS_RSA_WITH_RC4_128_MD5 (SSL 3.0)") ||
		f[0].Evidence.Data["negotiated_by"] != "none of the simulated clients" {
		t.Errorf("RC4 fallback finding: %+v", f)
	}
	// The attacks each weakness enables, named.
	for rule, attack := range map[string]string{ruleExport: "FREAK", rule3DESFallback: "SWEET32", ruleRC4Fallback: "Bar Mitzvah", ruleCBC: "LUCKY13",
		ruleDHWeak: "Logjam", ruleDHReuse: "Raccoon"} {
		if f := enginetest.Find(rep, rule); len(f) == 0 || !strings.Contains(f[0].Evidence.Data["attack"], attack) {
			t.Errorf("%s: attack %+v, want %s", rule, f, attack)
		}
	}
	if p := enginetest.Observations(rep, "tls.profile"); len(p) != 1 || p[0].Value != "none" {
		t.Errorf("profile: %+v", p)
	}
}

// TestNegotiatedWeakSuites: when a captured client profile would get 3DES
// or RC4 (the server offers nothing else at TLS 1.2), the full-severity
// rules are reported, naming the clients.
func TestNegotiatedWeakSuites(t *testing.T) {
	for _, c := range []struct {
		suite          uint16
		rule, fallback string
	}{{0x000A, rule3DES, rule3DESFallback}, {0x0005, ruleRC4, ruleRC4Fallback}} {
		srv := probetest.Start(t, probetest.Config{Suites: map[uint16][]uint16{tlsprobe.TLS12: {c.suite}}})
		rep := enginetest.Run(t, "https://"+srv.Addr+"/", engine.Safe, Config{})
		f := enginetest.Find(rep, c.rule)
		if len(f) != 1 || !strings.Contains(f[0].Evidence.Data["negotiated_by"], "OpenSSL 1.0.1") {
			t.Errorf("%s: %+v", c.rule, f)
		}
		if f := enginetest.Find(rep, c.fallback); len(f) != 0 {
			t.Errorf("%s as well: %+v", c.fallback, f)
		}
	}
}

// TestForwardSecrecyFallback: RSA key exchange beside ECDHE, which every
// simulated client prefers, is the fallback rule; RSA key exchange alone
// is the full one, naming the clients.
func TestForwardSecrecyFallback(t *testing.T) {
	for _, c := range []struct {
		suites    []uint16
		want, not string
	}{
		{[]uint16{0xC02F, 0x002F}, ruleNoFSFallback, ruleNoFS}, // ECDHE-RSA-AES128-GCM, then RSA AES-128-CBC
		{[]uint16{0x002F, 0x009C}, ruleNoFS, ruleNoFSFallback}, // RSA AES-128-CBC and -GCM alone
	} {
		srv := probetest.Start(t, probetest.Config{Suites: map[uint16][]uint16{tlsprobe.TLS12: c.suites}, Curves: []uint16{23, 29}})
		rep := enginetest.Run(t, "https://"+srv.Addr+"/", engine.Safe, Config{})
		f := enginetest.Find(rep, c.want)
		if len(f) != 1 {
			t.Errorf("%04x: %s: %+v\n%s", c.suites, c.want, f, rules(rep))
			continue
		}
		if c.want == ruleNoFS && !strings.Contains(f[0].Evidence.Data["negotiated_by"], "Java") {
			t.Errorf("%04x: negotiated_by %q", c.suites, f[0].Evidence.Data["negotiated_by"])
		}
		if len(enginetest.Find(rep, c.not)) != 0 {
			t.Errorf("%04x: %s as well", c.suites, c.not)
		}
	}
}

// TestNonFIPS: suites outside the FIPS-approved set are reported under
// nist-800-53 alone, with the reason for each.
func TestNonFIPS(t *testing.T) {
	reg, _ := tlsprobe.Default()
	for id, want := range map[uint16]string{
		0xC02F: "",                  // ECDHE-RSA-AES128-GCM-SHA256
		0x1301: "",                  // TLS_AES_128_GCM_SHA256
		0xCCA8: "CHACHA20",          // ECDHE-RSA-CHACHA20-POLY1305
		0x1303: "CHACHA20",          // TLS_CHACHA20_POLY1305_SHA256
		0x002F: "RSA key transport", // RSA AES-128-CBC
		0x000A: "3DES",              // RSA 3DES
		0xC012: "3DES",              // ECDHE-RSA 3DES
		0x0041: "CAMELLIA",          // RSA Camellia-128
		0x0004: "RC4",               // RSA RC4-MD5
	} {
		s, _ := reg.Suite(id)
		if got := nonFIPSReason(s); (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("%s: %q, want %q", s.Name, got, want)
		}
	}
	srv := probetest.Start(t, probetest.Config{Suites: map[uint16][]uint16{tlsprobe.TLS12: {0xC02F, 0xCCA8}}, Curves: []uint16{23}})
	rep := enginetest.RunWith(t, "https://"+srv.Addr+"/", engine.Safe, engine.Settings{Compliance: "nist-800-53"}, Config{})
	if f := enginetest.Find(rep, ruleNonFIPS); len(f) != 1 || !strings.Contains(f[0].Evidence.Data["suites"], "CHACHA20") ||
		strings.Contains(f[0].Evidence.Data["suites"], "AES_128_GCM") {
		t.Errorf("nist-800-53: %+v", f)
	}
	rep = enginetest.Run(t, "https://"+srv.Addr+"/", engine.Safe, Config{})
	if f := enginetest.Find(rep, ruleNonFIPS); len(f) != 0 {
		t.Errorf("without the scheme: %+v", f)
	}
}
