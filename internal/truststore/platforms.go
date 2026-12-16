package truststore

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"strings"
	"sync"
)

//go:embed platforms.json.gz
var platformsGz []byte

// Platform is a root program other than Mozilla's, or a platform's store.
type Platform struct {
	Name string // apple, chrome, microsoft, android, java
	Pool *x509.CertPool
	// Restricted are roots the program still trusts for the certificates
	// they issued, but not for new ones (Microsoft's NotBefore), by SHA-256.
	Restricted map[string]bool
}

// PlatformNames are the root programs Platforms returns, in order.
var PlatformNames = []string{"apple", "chrome", "microsoft", "android", "java"}

type platformRoot struct {
	Name      string `json:"name"`
	SHA256    string `json:"sha256"`
	Apple     bool   `json:"apple"`
	Chrome    bool   `json:"chrome"`
	Microsoft string `json:"microsoft"`
	Android   bool   `json:"android"`
	Java      bool   `json:"java"`
	PEM       string `json:"pem"`
}

var (
	platformsOnce sync.Once
	platforms     map[string]*Platform
	platformsErr  error
)

// Platforms returns Apple's, Google Chrome's, and Microsoft's root stores
// for TLS servers, embedded from the CCADB, and Android's (AOSP's) and
// Java's (a current JDK's cacerts) (scripts/update-roots.sh).
func Platforms() (map[string]*Platform, error) {
	platformsOnce.Do(func() { platforms, platformsErr = parsePlatforms(platformsGz) })
	return platforms, platformsErr
}

func parsePlatforms(gz []byte) (map[string]*Platform, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(zr)
	if err != nil {
		return nil, err
	}
	var roots []platformRoot
	if err := json.Unmarshal(data, &roots); err != nil {
		return nil, err
	}
	out := map[string]*Platform{}
	for _, n := range PlatformNames {
		out[n] = &Platform{Name: n, Pool: x509.NewCertPool(), Restricted: map[string]bool{}}
	}
	for _, r := range roots {
		block, _ := pem.Decode([]byte(r.PEM))
		if block == nil {
			return nil, errors.New("platform roots: " + r.Name + ": no PEM data")
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue // a root Go can't parse (an odd encoding): left out
		}
		if r.Apple {
			out["apple"].Pool.AddCert(c)
		}
		if r.Chrome {
			out["chrome"].Pool.AddCert(c)
		}
		if r.Android {
			out["android"].Pool.AddCert(c)
		}
		if r.Java {
			out["java"].Pool.AddCert(c)
		}
		if r.Microsoft != "" {
			out["microsoft"].Pool.AddCert(c)
			if r.Microsoft == "notbefore" {
				out["microsoft"].Restricted[strings.ToLower(r.SHA256)] = true
			}
		}
	}
	return out, nil
}

// Fingerprint is a certificate's SHA-256, in lowercase hex.
func Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}
