package tlscheck

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/tlsx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Revocation{}) }

const ruleRevoked = "tls.cert.revoked"

// maxCRLBytes bounds a downloaded CRL. Most are far smaller; larger ones
// are skipped with a note.
const maxCRLBytes = 32 << 20

// Revocation checks whether the server's certificate has been revoked: from
// a stapled OCSP response if the server sent one, otherwise from the CA's
// CRL (the method Let's Encrypt and others now rely on), otherwise from its
// OCSP responder. It contacts the CA's servers, so it can be turned off with
// --exclude tls.revocation.
type Revocation struct{}

func (Revocation) Meta() engine.Meta {
	return engine.Meta{
		ID:   "tls.revocation",
		Name: "TLS certificate revocation",
		Description: "Checks whether the certificate is revoked: stapled OCSP, then the CA's CRL, then its OCSP " +
			"responder. Contacts the CA (exclude it to avoid that).",
		Phase:         engine.PhaseDiscovery,
		Intrusiveness: engine.Passive,
		Tags:          []string{"tls", "certificate"},
		Rules:         []string{ruleRevoked},
		Observes:      []string{"tls.revocation"},
	}
}

func (Revocation) Run(ctx context.Context, env *engine.Env) error {
	info, ok := engine.Get(env.KB, facts.TLS)
	if !ok || len(info.State.PeerCertificates) == 0 {
		return nil
	}
	leaf := info.State.PeerCertificates[0]
	if info.Issuer == nil {
		env.Note("the certificate's issuer is unknown, so its revocation status could not be checked")
		return nil
	}

	var result tlsx.Revocation
	var err error
	switch {
	case len(info.State.OCSPResponse) > 0:
		result, err = tlsx.FromOCSP(info.State.OCSPResponse, leaf, info.Issuer, "stapled OCSP")
	case len(leaf.CRLDistributionPoints) > 0:
		result, err = fromCRL(ctx, env, leaf.CRLDistributionPoints, info)
	case len(leaf.OCSPServer) > 0:
		result, err = fromOCSP(ctx, env, leaf.OCSPServer[0], info)
	default:
		return nil // tls.certificate reports certificates without revocation information
	}
	if err != nil && !errors.Is(err, tlsx.ErrStaleCRL) {
		env.Note("revocation status unknown: " + err.Error())
		return nil
	}
	if errors.Is(err, tlsx.ErrStaleCRL) {
		env.Note("the CA's CRL is past its nextUpdate; its answer may be out of date")
	}

	data := map[string]string{"method": result.Method}
	if result.Status == tlsx.Revoked {
		data["revoked_at"] = result.RevokedAt.UTC().Format(time.RFC3339)
		data["reason"] = tlsx.ReasonName(result.Reason)
	}
	env.Observe(finding.Observation{Kind: "tls.revocation", Subject: tlsx.Fingerprint(leaf), Value: string(result.Status), Data: data})
	if result.Status == tlsx.Revoked {
		emit(env, finding.Finding{
			RuleID:     ruleRevoked,
			Confidence: finding.ConfidenceCertain,
			Location:   finding.Location{URL: siteURL(env, info.Addr)},
			Key:        label(0, leaf),
			Evidence:   finding.Evidence{Data: certData(leaf, data)},
		})
	}
	return nil
}

// fromCRL checks the first http CRL distribution point that answers.
func fromCRL(ctx context.Context, env *engine.Env, urls []string, info facts.TLSInfo) (tlsx.Revocation, error) {
	last := errors.New("no http CRL distribution point")
	for _, u := range urls {
		if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			last = err
			continue
		}
		ex, err := env.HTTP.DoWithLimit(req, maxCRLBytes)
		if err != nil {
			last = err
			continue
		}
		if ex.Response.StatusCode != http.StatusOK {
			last = fmt.Errorf("CRL %s: status %d", u, ex.Response.StatusCode)
			continue
		}
		if ex.Truncated {
			last = fmt.Errorf("CRL %s is larger than %d MB", u, maxCRLBytes>>20)
			continue
		}
		return tlsx.FromCRL(ex.Body, info.State.PeerCertificates[0], info.Issuer)
	}
	return tlsx.Revocation{}, last
}

func fromOCSP(ctx context.Context, env *engine.Env, responder string, info facts.TLSInfo) (tlsx.Revocation, error) {
	cert := info.State.PeerCertificates[0]
	body, err := tlsx.OCSPRequest(cert, info.Issuer)
	if err != nil {
		return tlsx.Revocation{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, responder, bytes.NewReader(body))
	if err != nil {
		return tlsx.Revocation{}, err
	}
	req.Header.Set("Content-Type", "application/ocsp-request")
	ex, err := env.HTTP.Do(req)
	if err != nil {
		return tlsx.Revocation{}, err
	}
	if ex.Response.StatusCode != http.StatusOK {
		return tlsx.Revocation{}, fmt.Errorf("OCSP %s: status %d", responder, ex.Response.StatusCode)
	}
	return tlsx.FromOCSP(ex.Body, cert, info.Issuer, "OCSP")
}
