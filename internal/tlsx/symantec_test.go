package tlsx

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/truststore"
)

// TestSymantecInSystemStore: a chain to a Symantec root that a system store
// still holds is distrusted, as browsers distrust it.
func TestSymantecInSystemStore(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "GeoTrust Global CA", Organization: []string{"GeoTrust Inc."}},
		NotBefore: time.Now().Add(-time.Hour * 24 * 3650), NotAfter: time.Now().Add(time.Hour * 24 * 3650),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, root, root, key.Public(), key)
	rootCert, _ := x509.ParseCertificate(der)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "old.example"}, DNSNames: []string{"old.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour * 24 * 30)}
	der, _ = x509.CreateCertificate(rand.Reader, leaf, rootCert, key.Public(), key)
	leafCert, _ := x509.ParseCertificate(der)

	pool := x509.NewCertPool()
	pool.AddCert(rootCert)
	tr := Verify([]*x509.Certificate{leafCert}, &truststore.Store{Pool: pool, System: true}, nil)
	if tr.Trusted() || tr.Distrusted == nil || tr.Distrusted.Name != "GeoTrust Global CA" {
		t.Errorf("trust: %+v", tr)
	}
	if !SymantecPKI(leafCert) || SymantecPKI(&x509.Certificate{Issuer: pkix.Name{Organization: []string{"DigiCert Inc"}}}) {
		t.Error("SymantecPKI")
	}
}
