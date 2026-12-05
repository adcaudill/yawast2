package tlsx_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/adcaudill/yawast2/internal/tlsx"
	"github.com/adcaudill/yawast2/internal/tlsx/tlsxtest"
)

func TestKeyInfo(t *testing.T) {
	rsa1024, _ := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // a deliberately weak key
	rsa2048, _ := rsa.GenerateKey(rand.Reader, 2048)
	p224, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for _, tt := range []struct {
		pub  any
		want string
	}{
		{&rsa1024.PublicKey, "RSA 1024 true"},
		{&rsa2048.PublicKey, "RSA 2048 false"},
		{&p224.PublicKey, "ECDSA P-224 224 true"},
		{&p256.PublicKey, "ECDSA P-256 256 false"},
	} {
		alg, bits, weak := tlsx.KeyInfo(tt.pub)
		if got := fmt.Sprint(alg, " ", bits, " ", weak); got != tt.want {
			t.Errorf("KeyInfo = %s, want %s", got, tt.want)
		}
	}
}

// TestROCA builds a modulus the way Infineon's RSALib built primes,
// p = k*M + (65537^a mod M), so it has the fingerprint; random keys do not.
func TestROCA(t *testing.T) {
	m := big.NewInt(1)
	for _, p := range []int64{3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83,
		89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167} {
		m.Mul(m, big.NewInt(p))
	}
	prime := func(a, k int64) *big.Int {
		g := new(big.Int).Exp(big.NewInt(65537), big.NewInt(a), m)
		return g.Add(g, new(big.Int).Mul(big.NewInt(k), m))
	}
	n := new(big.Int).Mul(prime(1234, 99991), prime(5678, 77773))
	if !tlsx.ROCA(&rsa.PublicKey{N: n, E: 65537}) {
		t.Error("ROCA-style modulus not detected")
	}
	for range 5 {
		k, _ := rsa.GenerateKey(rand.Reader, 2048)
		if tlsx.ROCA(&k.PublicKey) {
			t.Error("random key flagged as ROCA")
		}
	}
}

func TestSignatureStrength(t *testing.T) {
	for alg, want := range map[x509.SignatureAlgorithm]string{
		x509.MD5WithRSA: "broken", x509.MD2WithRSA: "broken", x509.SHA1WithRSA: "weak",
		x509.ECDSAWithSHA1: "weak", x509.SHA256WithRSA: "", x509.ECDSAWithSHA256: "",
	} {
		if got := tlsx.SignatureStrength(&x509.Certificate{SignatureAlgorithm: alg}); got != want {
			t.Errorf("%s: %q, want %q", alg, got, want)
		}
	}
}

func ext(oid asn1.ObjectIdentifier, value []byte) pkix.Extension {
	return pkix.Extension{Id: oid, Value: value}
}

func TestExtensions(t *testing.T) {
	root := tlsxtest.NewRoot(t, "Root")
	// Three SCTs (contents are not verified).
	sct := func(n byte) []byte { return append([]byte{0, 4}, n, n, n, n) }
	var entries []byte
	for i := range byte(3) {
		entries = append(entries, sct(i)...)
	}
	list := append([]byte{byte(len(entries) >> 8), byte(len(entries))}, entries...) //nolint:gosec // 18 bytes
	sctExt, _ := asn1.Marshal(list)
	staple, _ := asn1.Marshal([]int{5})
	tmpl := tlsxtest.Template("example.test")
	tmpl.ExtraExtensions = []pkix.Extension{
		ext(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}, sctExt),
		ext(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24}, staple),
	}
	c, _ := root.Issue(t, tmpl, nil)
	if n := tlsx.EmbeddedSCTs(c); n != 3 {
		t.Errorf("SCTs = %d, want 3", n)
	}
	if !tlsx.MustStaple(c) || tlsx.Precertificate(c) {
		t.Error("must-staple / precertificate")
	}
	poison := tlsxtest.Template("example.test")
	poison.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}, Critical: true, Value: []byte{5, 0}}}
	pc, _ := root.Issue(t, poison, nil)
	if !tlsx.Precertificate(pc) || tlsx.EmbeddedSCTs(pc) != 0 || tlsx.MustStaple(pc) {
		t.Error("precertificate")
	}
}

func TestMaxValidity(t *testing.T) {
	day := 24 * time.Hour
	for date, want := range map[string]time.Duration{
		"2017-06-01": 0, "2019-01-01": 825 * day, "2024-06-01": 398 * day, "2026-03-15": 200 * day,
		"2027-06-01": 100 * day, "2030-01-01": 47 * day,
	} {
		d, _ := time.Parse("2006-01-02", date)
		if got := tlsx.MaxValidity(d); got != want {
			t.Errorf("%s: %v, want %v", date, got/day, want/day)
		}
	}
}

func TestUsageAndChain(t *testing.T) {
	root := tlsxtest.NewRoot(t, "Root")
	inter := root.Intermediate(t, "Intermediate")
	tmpl := tlsxtest.Template("example.test")
	tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	leaf, _ := inter.Issue(t, tmpl, nil)
	if p := tlsx.UsageProblems(leaf); len(p) != 1 || !strings.Contains(p[0], "serverAuth") {
		t.Errorf("usage: %v", p)
	}
	good, _ := inter.Issue(t, tlsxtest.Template("example.test"), nil)
	if p := tlsx.UsageProblems(good); len(p) != 0 {
		t.Errorf("good usage: %v", p)
	}
	other := tlsxtest.NewRoot(t, "Other")
	issues := tlsx.ChainIssues([]*x509.Certificate{good, other.Cert, inter.Cert, root.Cert})
	if len(issues) != 4 { // out of order; unrelated cert; and two roots included
		t.Errorf("issues: %q", issues)
	}
	if issues := tlsx.ChainIssues([]*x509.Certificate{good, inter.Cert}); len(issues) != 0 {
		t.Errorf("a correct chain: %q", issues)
	}
}

func TestVerify(t *testing.T) {
	root := tlsxtest.NewRoot(t, "Root")
	inter := root.Intermediate(t, "Intermediate")
	tmpl := tlsxtest.Template("example.test")
	tmpl.IssuingCertificateURL = []string{"http://ca.test/inter.cer"}
	leaf, _ := inter.Issue(t, tmpl, nil)
	store := tlsxtest.Store(t, nil, root)

	if tr := tlsx.Verify([]*x509.Certificate{leaf, inter.Cert}, store, nil); !tr.Trusted() || len(tr.Fetched) != 0 {
		t.Errorf("complete chain: %+v", tr)
	}
	// Incomplete: the intermediate is fetched from the AIA URL.
	var fetched []string
	fetch := func(u string) (*x509.Certificate, error) { fetched = append(fetched, u); return inter.Cert, nil }
	if tr := tlsx.Verify([]*x509.Certificate{leaf}, store, fetch); !tr.Trusted() || len(tr.Fetched) != 1 ||
		fmt.Sprint(fetched) != "[http://ca.test/inter.cer]" {
		t.Errorf("incomplete chain: %+v %v", tr, fetched)
	}
	if tr := tlsx.Verify([]*x509.Certificate{leaf}, store, nil); tr.Trusted() || tr.Err == nil {
		t.Error("incomplete chain without fetching should not verify")
	}
	// Untrusted root.
	other := tlsxtest.Store(t, nil, tlsxtest.NewRoot(t, "Other"))
	if tr := tlsx.Verify([]*x509.Certificate{leaf, inter.Cert}, other, nil); tr.Trusted() {
		t.Error("untrusted chain verified")
	}
	// Expired leaf: trust is judged within its validity.
	old := tlsxtest.Template("example.test")
	old.NotBefore, old.NotAfter = time.Now().Add(-100*24*time.Hour), time.Now().Add(-10*24*time.Hour)
	expired, _ := inter.Issue(t, old, nil)
	if tr := tlsx.Verify([]*x509.Certificate{expired, inter.Cert}, store, nil); !tr.Trusted() {
		t.Errorf("expired but otherwise trusted: %v", tr.Err)
	}
	// A root distrusted for certificates issued after a date before the leaf.
	distrusting := tlsxtest.Store(t, map[string]string{"Root": time.Now().Add(-48 * time.Hour).Format("2006-01-02")}, root)
	if tr := tlsx.Verify([]*x509.Certificate{leaf, inter.Cert}, distrusting, nil); tr.Trusted() || tr.Distrusted == nil {
		t.Errorf("distrusted root: %+v", tr)
	}
}

func TestRevocation(t *testing.T) {
	root := tlsxtest.NewRoot(t, "Root")
	leaf, _ := root.Issue(t, tlsxtest.Template("example.test"), nil)
	other, _ := root.Issue(t, tlsxtest.Template("other.test"), nil)

	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: time.Now().Add(-time.Hour), NextUpdate: time.Now().Add(24 * time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: leaf.SerialNumber, RevocationTime: time.Now().Add(-time.Hour), ReasonCode: 1}},
	}, root.Cert, root.Key)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := tlsx.FromCRL(crlDER, leaf, root.Cert); err != nil || r.Status != tlsx.Revoked || r.Reason != 1 {
		t.Errorf("revoked by CRL: %+v %v", r, err)
	}
	if r, err := tlsx.FromCRL(crlDER, other, root.Cert); err != nil || r.Status != tlsx.Good {
		t.Errorf("not on the CRL: %+v %v", r, err)
	}
	// A CRL signed by another CA is rejected.
	stranger := tlsxtest.NewRoot(t, "Stranger")
	if _, err := tlsx.FromCRL(crlDER, leaf, stranger.Cert); err == nil {
		t.Error("CRL from the wrong issuer accepted")
	}
	stale, _ := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(2),
		ThisUpdate: time.Now().Add(-48 * time.Hour), NextUpdate: time.Now().Add(-24 * time.Hour)}, root.Cert, root.Key)
	if _, err := tlsx.FromCRL(stale, other, root.Cert); !errors.Is(err, tlsx.ErrStaleCRL) {
		t.Errorf("stale CRL: %v", err)
	}

	resp, err := ocsp.CreateResponse(root.Cert, root.Cert, ocsp.Response{Status: ocsp.Revoked, SerialNumber: leaf.SerialNumber,
		ThisUpdate: time.Now().Add(-time.Hour), NextUpdate: time.Now().Add(time.Hour), RevokedAt: time.Now().Add(-time.Hour),
		RevocationReason: ocsp.KeyCompromise}, root.Key)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := tlsx.FromOCSP(resp, leaf, root.Cert, "stapled OCSP"); err != nil || r.Status != tlsx.Revoked || r.Method != "stapled OCSP" {
		t.Errorf("OCSP: %+v %v", r, err)
	}
}

func TestP256(t *testing.T) {
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if !tlsx.P256(&p256.PublicKey) || tlsx.P256(&p384.PublicKey) || tlsx.P256(ed25519.PublicKey(make([]byte, 32))) {
		t.Error("P256 misclassified a key")
	}
}
