package tlsx

import (
	"crypto/x509"
	"time"

	"github.com/adcaudill/yawast2/internal/truststore"
)

// FetchIssuer retrieves a CA certificate from an AIA "CA Issuers" URL.
type FetchIssuer func(url string) (*x509.Certificate, error)

// maxAIAFetches bounds the issuer certificates fetched to complete a chain.
const maxAIAFetches = 3

// Trust is the result of validating a served chain.
type Trust struct {
	// Chains are the valid chains (leaf first, root last) whose root does
	// not distrust the leaf.
	Chains [][]*x509.Certificate
	// Fetched are issuer certificates the server did not send, fetched from
	// AIA URLs to build a chain: if non-empty, the served chain is
	// incomplete.
	Fetched []*x509.Certificate
	// Distrusted is set when chains exist, but every one ends at a root
	// distrusted for certificates issued when the leaf was.
	Distrusted *truststore.Root
	// Err explains why no chain was found.
	Err error
}

// Trusted reports whether a valid chain exists.
func (t Trust) Trusted() bool { return len(t.Chains) > 0 }

// Verify validates the served chain (leaf first) against store, completing
// it from AIA URLs with fetch (if not nil). Expiry and key usage are judged
// separately: chains are verified at a time within the leaf's validity, for
// any key usage.
func Verify(served []*x509.Certificate, store *truststore.Store, fetch FetchIssuer) Trust {
	leaf := served[0]
	at := time.Now()
	if at.Before(leaf.NotBefore) {
		at = leaf.NotBefore.Add(time.Second)
	} else if at.After(leaf.NotAfter) {
		at = leaf.NotAfter.Add(-time.Second)
	}
	pool := x509.NewCertPool()
	known := append([]*x509.Certificate{}, served...)
	for _, c := range served[1:] {
		pool.AddCert(c)
	}
	verify := func() ([][]*x509.Certificate, error) {
		return leaf.Verify(x509.VerifyOptions{Roots: store.Pool, Intermediates: pool, CurrentTime: at,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	}

	var t Trust
	chains, err := verify()
	for fetches := 0; err != nil && fetch != nil && fetches < maxAIAFetches; fetches++ {
		next := missingIssuerURL(known)
		if next == "" {
			break
		}
		issuer, ferr := fetch(next)
		if ferr != nil {
			break
		}
		t.Fetched = append(t.Fetched, issuer)
		known = append(known, issuer)
		pool.AddCert(issuer)
		chains, err = verify()
	}
	if err != nil {
		t.Fetched = nil
		t.Err = err
		return t
	}
	for _, chain := range chains {
		root, ok := store.Lookup(chain[len(chain)-1])
		if ok && root.DistrustedFor(leaf.NotBefore) {
			if t.Distrusted == nil {
				t.Distrusted = root
			}
			continue
		}
		t.Chains = append(t.Chains, chain)
	}
	if len(t.Chains) > 0 {
		t.Distrusted = nil
	}
	return t
}

// missingIssuerURL returns the AIA issuer URL of the first certificate
// (closest to the leaf) whose issuer is not among known, or "".
func missingIssuerURL(known []*x509.Certificate) string {
	for _, c := range known {
		if SelfSigned(c) {
			continue
		}
		found := false
		for _, other := range known {
			if other != c && c.CheckSignatureFrom(other) == nil {
				found = true
				break
			}
		}
		if !found && len(c.IssuingCertificateURL) > 0 {
			return c.IssuingCertificateURL[0]
		}
	}
	return ""
}
