// Package tlsxtest builds certificate hierarchies for tests: roots,
// intermediates, and leaves with whatever properties a test needs.
package tlsxtest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/truststore"
)

var serial atomic.Int64

// CA is a certificate authority that can issue certificates.
type CA struct {
	Cert *x509.Certificate
	Key  crypto.Signer
}

// Key returns a new P-256 key.
func Key(t testing.TB) crypto.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// KeyP384 returns a new P-384 key, the default for CAs: Chrome distrusts
// CA keys using P-256 from March 15, 2027.
func KeyP384(t testing.TB) crypto.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// Template returns a leaf template for the given names, valid from an hour
// ago for 90 days.
func Template(names ...string) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(serial.Add(1) + 1000),
		Subject:      pkix.Name{CommonName: first(names)},
		DNSNames:     names,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
}

func first(names []string) string {
	if len(names) > 0 {
		return names[0]
	}
	return "leaf"
}

// NewRoot creates a self-signed root CA with a P-384 key.
func NewRoot(t testing.TB, name string) *CA {
	t.Helper()
	return NewRootKey(t, name, KeyP384(t))
}

// NewRootKey creates a self-signed root CA with key.
func NewRootKey(t testing.TB, name string, key crypto.Signer) *CA {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial.Add(1) + 1000),
		Subject:               pkix.Name{CommonName: name, Organization: []string{"Test"}},
		NotBefore:             time.Now().Add(-10 * 365 * 24 * time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &CA{Cert: c, Key: key}
}

// Intermediate issues an intermediate CA with a P-384 key.
func (ca *CA) Intermediate(t testing.TB, name string) *CA {
	t.Helper()
	return ca.IntermediateKey(t, name, KeyP384(t))
}

// IntermediateKey issues an intermediate CA with key.
func (ca *CA) IntermediateKey(t testing.TB, name string, key crypto.Signer) *CA {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial.Add(1) + 1000),
		Subject:               pkix.Name{CommonName: name, Organization: []string{"Test"}},
		NotBefore:             time.Now().Add(-365 * 24 * time.Hour),
		NotAfter:              time.Now().Add(5 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, key.Public(), ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &CA{Cert: c, Key: key}
}

// Issue signs tmpl with the CA for key (a new P-256 key if nil).
func (ca *CA) Issue(t testing.TB, tmpl *x509.Certificate, key crypto.Signer) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	if key == nil {
		key = Key(t)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, key.Public(), ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, key
}

// Store returns a trust store holding the given roots; distrust maps a
// root's name to its distrust-after date (YYYY-MM-DD).
func Store(t testing.TB, distrust map[string]string, roots ...*CA) *truststore.Store {
	t.Helper()
	var list []truststore.Root
	for _, r := range roots {
		list = append(list, truststore.Root{
			Name: r.Cert.Subject.CommonName, Owner: "Test", DistrustAfter: distrust[r.Cert.Subject.CommonName],
			PEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.Cert.Raw})),
		})
	}
	data, _ := json.Marshal(list)
	s, err := truststore.Parse(data, "test")
	if err != nil {
		t.Fatal(err)
	}
	return s
}
