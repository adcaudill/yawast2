package tlscheck

import (
	"crypto/rsa"
	"crypto/x509"
	"math/big"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/tlsprobe"
)

func rsaLeaf(bits int) *x509.Certificate {
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	return &x509.Certificate{PublicKey: &rsa.PublicKey{N: n, E: 65537}}
}

// TestGrade: the guide's score and caps for configurations whose grade
// SSL Labs' guide fixes.
func TestGrade(t *testing.T) {
	t.Parallel()
	reg, err := tlsprobe.Default()
	if err != nil {
		t.Fatal(err)
	}
	modern := func() *tlsprobe.Result {
		return &tlsprobe.Result{
			Versions: []uint16{tlsprobe.TLS12, tlsprobe.TLS13},
			Suites: map[uint16][]uint16{
				tlsprobe.TLS12: {0xC02F, 0xC030}, // ECDHE-RSA AES-128-GCM, AES-256-GCM
				tlsprobe.TLS13: {0x1301, 0x1302},
			},
			Groups12: []uint16{0x001D}, Groups13: []uint16{0x001D}, // x25519
		}
	}
	for _, tt := range []struct {
		name  string
		res   func() *tlsprobe.Result
		leaf  *x509.Certificate
		rules []string
		grade string
		score int
		cap   string // a cap reason expected, in part
	}{
		{"modern, no HSTS check (not HTTP)", modern, rsaLeaf(2048), nil, "A+", 93, ""},
		{"modern, HSTS on", modern, rsaLeaf(2048), []string{"hsts:checked"}, "A+", 93, ""},
		{"modern, no HSTS", modern, rsaLeaf(2048), []string{"hsts:checked", "http.headers.hsts.missing"}, "A-", 93, ""},
		{"no TLS 1.3", func() *tlsprobe.Result {
			r := modern()
			r.Versions = []uint16{tlsprobe.TLS12}
			return r
		}, rsaLeaf(2048), nil, "A-", 93, ""},
		{"TLS 1.0 too", func() *tlsprobe.Result {
			r := modern()
			r.Versions = append([]uint16{tlsprobe.TLS10}, r.Versions...)
			r.Suites[tlsprobe.TLS10] = []uint16{0xC013} // ECDHE-RSA AES-128-CBC
			return r
		}, rsaLeaf(2048), nil, "B", 91, "TLS 1.0 or 1.1"},
		{"3DES with TLS 1.2", func() *tlsprobe.Result {
			r := modern()
			r.Suites[tlsprobe.TLS12] = append(r.Suites[tlsprobe.TLS12], 0x000A)
			return r
		}, rsaLeaf(2048), nil, "C", 93, "SWEET32"},
		{"export suites", func() *tlsprobe.Result {
			r := modern()
			r.Suites[tlsprobe.TLS12] = append(r.Suites[tlsprobe.TLS12], 0x0003) // RSA_EXPORT RC4_40
			return r
		}, rsaLeaf(2048), nil, "F", 0, "export"},
		{"a 1024-bit key", modern, rsaLeaf(1024), nil, "B", 0, "weak key"},
		{"a 512-bit key", modern, rsaLeaf(512), nil, "F", 0, "insecure key"},
		{"SSL 2.0", func() *tlsprobe.Result {
			r := modern()
			r.SSLv2 = true
			return r
		}, rsaLeaf(2048), nil, "F", 0, "SSL 2.0"},
		{"Heartbleed", modern, rsaLeaf(2048), []string{"tls.heartbleed"}, "F", 93, "Heartbleed"},
		{"untrusted", modern, rsaLeaf(2048), []string{"tls.cert.untrusted"}, "T", 93, "trusted"},
		{"name mismatch", modern, rsaLeaf(2048), []string{"tls.cert.hostname-mismatch", "tls.cert.untrusted"}, "M", 93, "host name"},
		{"no forward secrecy, no AEAD", func() *tlsprobe.Result {
			return &tlsprobe.Result{Versions: []uint16{tlsprobe.TLS12}, Suites: map[uint16][]uint16{tlsprobe.TLS12: {0x002F, 0x0035}}} // RSA AES-CBC
		}, rsaLeaf(2048), nil, "B", 93, "forward secrecy"},
		{"CRIME", modern, rsaLeaf(2048), []string{"tls.compression"}, "C", 93, "CRIME"},
	} {
		g := rate(gradeInput{res: tt.res(), reg: reg, leaf: tt.leaf, rules: set(tt.rules)})
		if g.grade != tt.grade {
			t.Errorf("%s: grade %s, want %s (%+v)", tt.name, g.grade, tt.grade, g)
		}
		if tt.score > 0 && g.score != tt.score {
			t.Errorf("%s: score %d, want %d (%+v)", tt.name, g.score, tt.score, g)
		}
		if tt.cap != "" && !strings.Contains(strings.Join(g.caps, "; "), tt.cap) {
			t.Errorf("%s: caps %v, want one naming %q", tt.name, g.caps, tt.cap)
		}
	}
}

func set(xs []string) map[string]bool {
	m := map[string]bool{}
	for _, x := range xs {
		m[x] = true
	}
	return m
}
