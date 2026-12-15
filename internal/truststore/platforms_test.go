package truststore

import (
	"bytes"
	"compress/gzip"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"strings"
	"testing"
)

// TestPlatforms: real roots verify only in the programs the CCADB says
// include them (2026-12 data): ISRG Root X1 everywhere; Buypass Class 2
// in Apple's and Microsoft's; Certainly Root R1 in Apple's and Chrome's;
// Chambers of Commerce Root - 2008 (Camerfirma) in Microsoft's alone; and
// DigiCert Trusted Root G4 in all three but not Mozilla's.
func TestPlatforms(t *testing.T) {
	t.Parallel()
	plats, err := Platforms()
	if err != nil {
		t.Fatal(err)
	}
	zr, _ := gzip.NewReader(bytes.NewReader(platformsGz))
	data, _ := io.ReadAll(zr)
	var roots []platformRoot
	if err := json.Unmarshal(data, &roots); err != nil {
		t.Fatal(err)
	}
	cert := func(name string) *x509.Certificate {
		for _, r := range roots {
			if r.Name == name {
				b, _ := pem.Decode([]byte(r.PEM))
				c, err := x509.ParseCertificate(b.Bytes)
				if err != nil {
					t.Fatal(err)
				}
				return c
			}
		}
		t.Fatalf("no root %q", name)
		return nil
	}
	moz, _ := Mozilla()
	for name, want := range map[string]string{
		"ISRG Root X1":                     "apple chrome microsoft mozilla",
		"Buypass Class 2 Root CA":          "apple microsoft",
		"Certainly Root R1":                "apple chrome mozilla",
		"Chambers of Commerce Root - 2008": "microsoft",
		"DigiCert Trusted Root G4":         "apple chrome microsoft",
	} {
		c := cert(name)
		var got []string
		for _, p := range PlatformNames {
			if _, err := c.Verify(x509.VerifyOptions{Roots: plats[p].Pool, CurrentTime: c.NotBefore.Add(1),
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err == nil {
				got = append(got, p)
			}
		}
		if _, ok := moz.Lookup(c); ok {
			got = append(got, "mozilla")
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%s: trusted by %v, want %s", name, got, want)
		}
	}
}
