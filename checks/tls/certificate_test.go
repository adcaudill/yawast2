package tlscheck

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/tlsx/tlsxtest"
	"github.com/adcaudill/yawast2/internal/truststore"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// pki is a root and intermediate, trusted by store; public says whether the
// test treats the root as part of Mozilla's store.
type pki struct {
	root, inter *tlsxtest.CA
	store       *truststore.Store
}

func newPKI(t *testing.T, distrust map[string]string, public bool) *pki {
	t.Helper()
	p := &pki{root: tlsxtest.NewRoot(t, "Test Root")}
	p.inter = p.root.Intermediate(t, "Test Intermediate")
	p.store = tlsxtest.Store(t, distrust, p.root)
	prev := mozillaStore
	if public {
		mozillaStore = func() (*truststore.Store, error) { return p.store, nil }
	} else {
		other := tlsxtest.Store(t, nil, tlsxtest.NewRoot(t, "Unrelated Public Root"))
		mozillaStore = func() (*truststore.Store, error) { return other, nil }
	}
	t.Cleanup(func() { mozillaStore = prev })
	return p
}

// leafTemplate is valid for 127.0.0.1 with three embedded SCTs and a CRL URL.
func leafTemplate() *x509.Certificate {
	tmpl := tlsxtest.Template()
	tmpl.DNSNames = nil
	tmpl.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	tmpl.CRLDistributionPoints = []string{"http://crl.test/ca.crl"}
	var entries []byte
	for i := range byte(3) {
		entries = append(entries, 0, 4, i, i, i, i)
	}
	list, _ := asn1.Marshal(append([]byte{0, byte(len(entries))}, entries...)) //nolint:gosec // 18 bytes
	tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}, Value: list})
	return tmpl
}

// serve starts an HTTPS server presenting chain (leaf first) with key.
func serve(t *testing.T, key crypto.Signer, staple []byte, chain ...*x509.Certificate) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") }))
	var raw [][]byte
	for _, c := range chain {
		raw = append(raw, c.Raw)
	}
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: raw, PrivateKey: key, OCSPStaple: staple}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL + "/"
}

func scan(t *testing.T, target string, store *truststore.Store, checks ...engine.Check) *finding.Report {
	t.Helper()
	return enginetest.RunWith(t, target, engine.Passive, engine.Settings{TrustStore: store}, checks...)
}

func rules(rep *finding.Report) string {
	var ids []string
	for _, f := range rep.Findings {
		ids = append(ids, f.RuleID+" "+f.Key)
	}
	sort.Strings(ids)
	return strings.Join(ids, "\n")
}

func TestGoodCertificate(t *testing.T) {
	p := newPKI(t, nil, true)
	leaf, key := p.inter.Issue(t, leafTemplate(), nil)
	staple, err := ocsp.CreateResponse(p.inter.Cert, p.inter.Cert, ocsp.Response{Status: ocsp.Good,
		SerialNumber: leaf.SerialNumber, ThisUpdate: time.Now().Add(-time.Hour), NextUpdate: time.Now().Add(time.Hour)}, p.inter.Key)
	if err != nil {
		t.Fatal(err)
	}
	rep := scan(t, serve(t, key, staple, leaf, p.inter.Cert), p.store, Certificate{}, Revocation{})
	if len(rep.Findings) != 0 {
		t.Errorf("findings on a good certificate:\n%s", rules(rep))
	}
	conn := enginetest.Observations(rep, "tls.connection")
	if len(conn) != 1 || conn[0].Value != "TLS 1.3" || conn[0].Data["trusted"] != "true" || conn[0].Data["ocsp_stapled"] != "true" {
		t.Errorf("connection: %+v", conn)
	}
	certs := enginetest.Observations(rep, "tls.certificate")
	roles := map[string]bool{}
	for _, c := range certs {
		roles[c.Value] = true
	}
	if len(certs) != 2 || !roles["leaf"] || !roles["intermediate"] {
		t.Errorf("certificates: %+v", certs)
	}
	if r := enginetest.Observations(rep, "tls.revocation"); len(r) != 1 || r[0].Value != "good" || r[0].Data["method"] != "stapled OCSP" {
		t.Errorf("revocation: %+v", r)
	}
}

func TestCertificateProblems(t *testing.T) {
	p := newPKI(t, nil, false)

	// Expired, for the wrong name, and self-signed.
	self := tlsxtest.Template("example.test")
	self.NotBefore, self.NotAfter = time.Now().Add(-60*24*time.Hour), time.Now().Add(-24*time.Hour)
	selfKey := tlsxtest.Key(t)
	der, _ := x509.CreateCertificate(rand.Reader, self, self, selfKey.Public(), selfKey)
	selfCert, _ := x509.ParseCertificate(der)
	rep := scan(t, serve(t, selfKey, nil, selfCert), p.store, Certificate{})
	got := rules(rep)
	for _, want := range []string{ruleExpired, ruleMismatch, ruleUntrusted} {
		if !strings.Contains(got, want) {
			t.Errorf("self-signed, expired, wrong name: missing %s in\n%s", want, got)
		}
	}
	if f := enginetest.Find(rep, ruleUntrusted); len(f) != 1 || f[0].Evidence.Data["reason"] != "self-signed certificate" {
		t.Errorf("untrusted: %+v", f)
	}

	// A CN-only leaf with a weak key, a client-only EKU, and Must-Staple
	// (not stapled).
	weak, _ := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // a deliberately weak key
	tmpl := leafTemplate()
	tmpl.IPAddresses = nil
	tmpl.Subject.CommonName = "127.0.0.1"
	tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	mustStaple, _ := asn1.Marshal([]int{5})
	tmpl.ExtraExtensions = append(tmpl.ExtraExtensions,
		pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24}, Value: mustStaple})
	leaf, _ := p.inter.Issue(t, tmpl, weak)
	got = rules(scan(t, serve(t, weak, nil, leaf, p.inter.Cert), p.store, Certificate{}))
	for _, want := range []string{ruleNoSAN, ruleWeakKey, ruleUsage, ruleMustStaple} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in\n%s", want, got)
		}
	}
	for _, unwanted := range []string{ruleMismatch, ruleUntrusted, ruleValidity, ruleCT} {
		if strings.Contains(got, unwanted) {
			t.Errorf("unexpected %s (not public, or covered by no-san) in\n%s", unwanted, got)
		}
	}

	// A precertificate: clients reject its critical poison extension, so it
	// is untrusted as well, with that reason.
	pre := leafTemplate()
	pre.ExtraExtensions = append(pre.ExtraExtensions,
		pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}, Critical: true, Value: []byte{5, 0}})
	preCert, preKey := p.inter.Issue(t, pre, nil)
	rep = scan(t, serve(t, preKey, nil, preCert, p.inter.Cert), p.store, Certificate{})
	if got := rules(rep); got != rulePrecert+" leaf (leaf)\n"+ruleUntrusted+" leaf (leaf)" {
		t.Errorf("precertificate:\n%s", got)
	}
	if f := enginetest.Find(rep, ruleUntrusted); len(f) != 1 || !strings.Contains(f[0].Evidence.Data["reason"], "rejected") {
		t.Errorf("precertificate reason: %+v", f)
	}
}

func TestIncompleteAndDistrustedChains(t *testing.T) {
	p := newPKI(t, nil, false)
	aia := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(p.inter.Cert.Raw) }))
	defer aia.Close()
	tmpl := leafTemplate()
	tmpl.IssuingCertificateURL = []string{aia.URL + "/inter.cer"}
	leaf, key := p.inter.Issue(t, tmpl, nil)

	// The server omits the intermediate; it is fetched from the AIA URL.
	rep := scan(t, serve(t, key, nil, leaf), p.store, Certificate{})
	if got := rules(rep); got != ruleIncomplete+" leaf (leaf)" {
		t.Errorf("incomplete chain:\n%s", got)
	}
	fetched := false
	for _, o := range enginetest.Observations(rep, "tls.certificate") {
		fetched = fetched || o.Value == "fetched"
	}
	if !fetched {
		t.Error("the fetched intermediate is not observed")
	}

	// A root distrusted for certificates issued after yesterday.
	d := newPKI(t, map[string]string{"Test Root": time.Now().Add(-48 * time.Hour).Format("2006-01-02")}, false)
	leaf2, key2 := d.inter.Issue(t, leafTemplate(), nil)
	rep = scan(t, serve(t, key2, nil, leaf2, d.inter.Cert), d.store, Certificate{})
	if f := enginetest.Find(rep, ruleDistrusted); len(f) != 1 || f[0].Evidence.Data["root"] != "Test Root" {
		t.Errorf("distrusted: %s", rules(rep))
	}
}

func TestPublicPolicy(t *testing.T) {
	p := newPKI(t, nil, true)
	tmpl := leafTemplate()
	tmpl.ExtraExtensions = nil // no SCTs
	tmpl.CRLDistributionPoints = nil
	tmpl.NotAfter = time.Now().Add(400 * 24 * time.Hour)
	leaf, key := p.inter.Issue(t, tmpl, nil)
	got := rules(scan(t, serve(t, key, nil, leaf, p.inter.Cert), p.store, Certificate{}))
	for _, want := range []string{ruleValidity, ruleCT, ruleNoRevocation} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in\n%s", want, got)
		}
	}
}

func TestCTNotRequiredBeforeMay2018(t *testing.T) {
	p := newPKI(t, nil, true)
	tmpl := leafTemplate()
	tmpl.ExtraExtensions = nil
	tmpl.NotBefore = time.Date(2017, 6, 1, 0, 0, 0, 0, time.UTC)
	tmpl.NotAfter = time.Now().Add(30 * 24 * time.Hour * 2)
	leaf, key := p.inter.Issue(t, tmpl, nil)
	if got := rules(scan(t, serve(t, key, nil, leaf, p.inter.Cert), p.store, Certificate{})); strings.Contains(got, ruleCT) {
		t.Errorf("CT judged for a certificate issued before the requirement:\n%s", got)
	}
}

func TestRevokedByCRL(t *testing.T) {
	p := newPKI(t, nil, false)
	var crl []byte
	crlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(crl) }))
	defer crlSrv.Close()
	tmpl := leafTemplate()
	tmpl.CRLDistributionPoints = []string{crlSrv.URL + "/ca.crl"}
	leaf, key := p.inter.Issue(t, tmpl, nil)
	var err error
	crl, err = x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1),
		ThisUpdate: time.Now().Add(-time.Hour), NextUpdate: time.Now().Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: leaf.SerialNumber, RevocationTime: time.Now().Add(-time.Hour), ReasonCode: 1}},
	}, p.inter.Cert, p.inter.Key)
	if err != nil {
		t.Fatal(err)
	}
	rep := scan(t, serve(t, key, nil, leaf, p.inter.Cert), p.store, Certificate{}, Revocation{})
	if f := enginetest.Find(rep, ruleRevoked); len(f) != 1 || f[0].Evidence.Data["method"] != "CRL" || f[0].Evidence.Data["reason"] != "keyCompromise" {
		t.Errorf("revoked: %s", rules(rep))
	}
}

func TestOnlyHTTPS(t *testing.T) {
	p := newPKI(t, nil, false)
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	if rep := scan(t, srv.URL, p.store, Certificate{}, Revocation{}); len(rep.Findings)+len(rep.Observations) != 0 {
		t.Errorf("http target: %s", rules(rep))
	}
}

func TestChromeP256CA(t *testing.T) {
	publicStore := func(t *testing.T, roots ...*tlsxtest.CA) *truststore.Store {
		t.Helper()
		store := tlsxtest.Store(t, nil, roots...)
		prev := mozillaStore
		mozillaStore = func() (*truststore.Store, error) { return store, nil }
		t.Cleanup(func() { mozillaStore = prev })
		return store
	}

	t.Run("P-256 intermediate", func(t *testing.T) {
		root := tlsxtest.NewRoot(t, "P-384 Root")
		inter := root.IntermediateKey(t, "P-256 Intermediate", tlsxtest.Key(t))
		store := publicStore(t, root)
		leaf, key := inter.Issue(t, leafTemplate(), nil)
		f := enginetest.Find(scan(t, serve(t, key, nil, leaf, inter.Cert), store, Certificate{}), ruleP256CA)
		if len(f) != 1 || f[0].Evidence.Data["p256_ca_keys"] != "P-256 Intermediate (intermediate)" ||
			f[0].Evidence.Data["chrome_distrust"] != "2027-03-15" {
			t.Fatalf("findings: %+v", f)
		}
	})

	t.Run("P-256 root", func(t *testing.T) {
		root := tlsxtest.NewRootKey(t, "P-256 Root", tlsxtest.Key(t))
		inter := root.Intermediate(t, "P-384 Intermediate")
		store := publicStore(t, root)
		leaf, key := inter.Issue(t, leafTemplate(), nil)
		f := enginetest.Find(scan(t, serve(t, key, nil, leaf, inter.Cert), store, Certificate{}), ruleP256CA)
		if len(f) != 1 || f[0].Evidence.Data["p256_ca_keys"] != "P-256 Root (root)" {
			t.Fatalf("findings: %+v", f)
		}
	})

	t.Run("private CA", func(t *testing.T) {
		root := tlsxtest.NewRootKey(t, "Private P-256 Root", tlsxtest.Key(t))
		store := tlsxtest.Store(t, nil, root)
		publicStore(t, tlsxtest.NewRoot(t, "Unrelated Public Root"))
		leaf, key := root.Issue(t, leafTemplate(), nil)
		if got := rules(scan(t, serve(t, key, nil, leaf), store, Certificate{})); strings.Contains(got, ruleP256CA) {
			t.Errorf("judged a private CA by Chrome's policy:\n%s", got)
		}
	})

	t.Run("cross-signed to a P-384 root", func(t *testing.T) {
		// One intermediate key, certified by a P-256 root and a P-384 root:
		// Chrome can still build a chain without P-256.
		old := tlsxtest.NewRootKey(t, "Old P-256 Root", tlsxtest.Key(t))
		next := tlsxtest.NewRoot(t, "New P-384 Root")
		k := tlsxtest.KeyP384(t)
		viaOld, viaNext := old.IntermediateKey(t, "Issuing CA", k), next.IntermediateKey(t, "Issuing CA", k)
		store := publicStore(t, old, next)
		leaf, key := viaOld.Issue(t, leafTemplate(), nil)
		rep := scan(t, serve(t, key, nil, leaf, viaOld.Cert, viaNext.Cert), store, Certificate{})
		if got := rules(rep); strings.Contains(got, ruleP256CA) {
			t.Errorf("reported although a chain avoids P-256:\n%s", got)
		}
	})
}
