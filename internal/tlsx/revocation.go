package tlsx

import (
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/ocsp"
)

// RevocationStatus is the outcome of a revocation check.
type RevocationStatus string

const (
	Good    RevocationStatus = "good"
	Revoked RevocationStatus = "revoked"
	Unknown RevocationStatus = "unknown"
)

// Revocation describes a certificate's revocation status and how it was
// determined.
type Revocation struct {
	Status    RevocationStatus
	Method    string // "stapled OCSP", "CRL", or "OCSP"
	RevokedAt time.Time
	Reason    int // RFC 5280 reason code, when revoked
}

// ReasonName names an RFC 5280 revocation reason code.
func ReasonName(code int) string {
	names := map[int]string{0: "unspecified", 1: "keyCompromise", 2: "cACompromise", 3: "affiliationChanged",
		4: "superseded", 5: "cessationOfOperation", 6: "certificateHold", 8: "removeFromCRL",
		9: "privilegeWithdrawn", 10: "aACompromise"}
	if n, ok := names[code]; ok {
		return n
	}
	return fmt.Sprint(code)
}

// FromOCSP reads an OCSP response (stapled, or from a responder) for leaf,
// verifying its signature against issuer.
func FromOCSP(der []byte, leaf, issuer *x509.Certificate, method string) (Revocation, error) {
	resp, err := ocsp.ParseResponseForCert(der, leaf, issuer)
	if err != nil {
		return Revocation{}, fmt.Errorf("OCSP response: %w", err)
	}
	r := Revocation{Method: method}
	switch resp.Status {
	case ocsp.Good:
		r.Status = Good
	case ocsp.Revoked:
		r.Status, r.RevokedAt, r.Reason = Revoked, resp.RevokedAt, resp.RevocationReason
	default:
		r.Status = Unknown
	}
	return r, nil
}

// OCSPRequest builds an OCSP request for leaf.
func OCSPRequest(leaf, issuer *x509.Certificate) ([]byte, error) {
	return ocsp.CreateRequest(leaf, issuer, nil)
}

// ErrStaleCRL reports a CRL past its nextUpdate.
var ErrStaleCRL = errors.New("CRL is past its nextUpdate")

// FromCRL looks for leaf in a CRL, verifying the CRL's signature against
// issuer. A CRL past its nextUpdate still reports revocations, with
// ErrStaleCRL for a good status.
func FromCRL(der []byte, leaf, issuer *x509.Certificate) (Revocation, error) {
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		return Revocation{}, fmt.Errorf("CRL: %w", err)
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return Revocation{}, fmt.Errorf("CRL signature: %w", err)
	}
	for _, e := range crl.RevokedCertificateEntries {
		if e.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
			return Revocation{Status: Revoked, Method: "CRL", RevokedAt: e.RevocationTime, Reason: e.ReasonCode}, nil
		}
	}
	r := Revocation{Status: Good, Method: "CRL"}
	if !crl.NextUpdate.IsZero() && time.Now().After(crl.NextUpdate) {
		return r, ErrStaleCRL
	}
	return r, nil
}
