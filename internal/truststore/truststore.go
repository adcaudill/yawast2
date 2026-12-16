// Package truststore provides the root certificates TLS checks validate
// against: by default Mozilla's root store (the roots Mozilla trusts for
// websites, from the CCADB), embedded and refreshed weekly, with the dates
// after which Mozilla distrusts new certificates from a root.
package truststore

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/adcaudill/yawast2/internal/datafile"
	"github.com/adcaudill/yawast2/pkg/finding"
)

//go:embed roots.json
var embedded []byte

// SourceURL is the CCADB report of the certificates in Mozilla's root store.
const SourceURL = "https://ccadb.my.salesforce-sites.com/mozilla/IncludedCACertificateReportPEMCSV"

// Root is a trusted root certificate.
type Root struct {
	Name  string `json:"name"`
	Owner string `json:"owner"`
	// DistrustAfter, if set, is the date after which certificates issued
	// under this root are no longer trusted for TLS.
	DistrustAfter string `json:"distrust_tls_after,omitempty"` // YYYY-MM-DD
	PEM           string `json:"pem"`

	cert     *x509.Certificate
	distrust time.Time
}

// Cert returns the parsed certificate.
func (r *Root) Cert() *x509.Certificate { return r.cert }

// Distrust returns the date after which certificates issued under the
// root are distrusted, or the zero time.
func (r *Root) Distrust() time.Time { return r.distrust }

// DistrustedFor reports whether a certificate issued at notBefore under this
// root is distrusted.
func (r *Root) DistrustedFor(notBefore time.Time) bool {
	return !r.distrust.IsZero() && notBefore.After(r.distrust)
}

// Store is a set of trusted roots. It is immutable and safe for concurrent
// use.
type Store struct {
	Pool  *x509.CertPool
	roots map[string]*Root // by SHA-256 of the DER
	// System is true for the operating system's store, which has no
	// distrust dates.
	System bool
	Source finding.DataSource
}

// Lookup returns the store's entry for a root certificate, if present.
func (s *Store) Lookup(c *x509.Certificate) (*Root, bool) {
	sum := sha256.Sum256(c.Raw)
	r, ok := s.roots[hex.EncodeToString(sum[:])]
	return r, ok
}

var (
	embeddedOnce  sync.Once
	embeddedStore *Store
	embeddedErr   error
)

// Mozilla returns the embedded Mozilla root store (parsed once).
func Mozilla() (*Store, error) {
	embeddedOnce.Do(func() { embeddedStore, embeddedErr = Parse(embedded, "embedded") })
	return embeddedStore, embeddedErr
}

// Load returns the store named by spec: "mozilla" (or ""), "system", a
// file path, or a URL (in the embedded JSON format).
func Load(ctx context.Context, spec string) (*Store, error) {
	switch spec {
	case "", "mozilla":
		return Mozilla()
	case "system":
		pool, err := x509.SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("system trust store: %w", err)
		}
		return &Store{Pool: pool, roots: map[string]*Root{}, System: true,
			Source: finding.DataSource{Name: "trust-store", Origin: "system", Version: "system"}}, nil
	}
	data, err := datafile.Read(ctx, spec, 8<<20)
	if err != nil {
		return nil, fmt.Errorf("trust store: %w", err)
	}
	return Parse(data, spec)
}

// Parse reads the embedded JSON format: a list of roots.
func Parse(data []byte, origin string) (*Store, error) {
	var roots []*Root
	if err := json.Unmarshal(data, &roots); err != nil {
		return nil, fmt.Errorf("trust store: %w", err)
	}
	if len(roots) == 0 {
		return nil, errors.New("trust store: no roots")
	}
	s := &Store{Pool: x509.NewCertPool(), roots: map[string]*Root{}}
	for _, r := range roots {
		block, _ := pem.Decode([]byte(r.PEM))
		if block == nil {
			return nil, fmt.Errorf("trust store: %s: no PEM data", r.Name)
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("trust store: %s: %w", r.Name, err)
		}
		r.cert = c
		if r.DistrustAfter != "" {
			if r.distrust, err = time.Parse("2006-01-02", r.DistrustAfter); err != nil {
				return nil, fmt.Errorf("trust store: %s: %w", r.Name, err)
			}
		}
		s.Pool.AddCert(c)
		sum := sha256.Sum256(c.Raw)
		s.roots[hex.EncodeToString(sum[:])] = r
	}
	sum := sha256.Sum256(data)
	s.Source = finding.DataSource{Name: "mozilla-roots", Origin: origin, Version: "sha256:" + hex.EncodeToString(sum[:])[:16]}
	return s, nil
}
