package tlscheck

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/miekg/dns"

	"github.com/adcaudill/yawast2/internal/dnsx"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(DANE{}) }

const (
	ruleDANEMismatch = "tls.dane.mismatch"
	ruleDANEUnsigned = "tls.dane.unsigned"
)

// DANE validates the TLSA records for the TLS service (_port._tcp.host,
// RFC 6698 and RFC 7671) against the certificate chain it serves, and
// checks that they are DNSSEC-signed: clients ignore unsigned TLSA records,
// and DANE-enforcing clients (mail servers, above all) refuse to connect
// when no record matches.
type DANE struct{}

func (DANE) Meta() engine.Meta {
	return engine.Meta{
		ID:            "tls.dane",
		Name:          "DANE TLSA records",
		Description:   "Validates the service's TLSA records against its certificate chain and checks their DNSSEC signatures.",
		Phase:         engine.PhaseDiscovery,
		Intrusiveness: engine.Passive,
		Tags:          []string{"tls", "dns"},
		Rules:         []string{ruleDANEMismatch, ruleDANEUnsigned},
		Observes:      []string{"tls.dane"},
	}
}

func (DANE) Run(ctx context.Context, env *engine.Env) error {
	info, ok := engine.Get(env.KB, facts.TLS)
	if !ok || info.State == nil || len(info.State.PeerCertificates) == 0 {
		return nil // no handshake (tls.certificate did not run or failed)
	}
	host, port, err := net.SplitHostPort(info.Addr)
	if err != nil || net.ParseIP(host) != nil {
		return nil
	}
	name := "_" + port + "._tcp." + host
	records, signed, err := tlsaRecords(ctx, env, name)
	if err != nil || len(records) == 0 {
		return nil
	}
	served := info.State.PeerCertificates
	var anchors []*x509.Certificate
	if info.Issuer != nil {
		anchors = append(anchors, info.Issuer)
	}
	var items, matched []string
	for _, r := range records {
		text := tlsaText(r)
		items = append(items, text)
		if TLSAMatches(r, served, anchors) {
			matched = append(matched, text)
		}
	}
	env.Observe(finding.Observation{Kind: "tls.dane", Subject: name, Value: fmt.Sprintf("%d of %d matching", len(matched), len(records)),
		Items: items, Data: map[string]string{"dnssec_signed": strconv.FormatBool(signed)}})
	loc := finding.Location{URL: siteURL(env, info.Addr)}
	data := map[string]string{"name": name, "records": strings.Join(items, "; ")}
	if len(matched) == 0 {
		env.Emit(finding.Finding{RuleID: ruleDANEMismatch, Confidence: finding.ConfidenceCertain, Location: loc,
			Evidence: finding.Evidence{Data: data}})
	}
	if !signed {
		env.Emit(finding.Finding{RuleID: ruleDANEUnsigned, Confidence: finding.ConfidenceFirm, Location: loc,
			Evidence: finding.Evidence{Data: data}})
	}
	return nil
}

func dnsClient(env *engine.Env) *dnsx.Client {
	if env.Settings.DNS != nil {
		return env.Settings.DNS
	}
	return dnsx.New(nil)
}

func tlsaRecords(ctx context.Context, env *engine.Env, name string) ([]*dns.TLSA, bool, error) {
	rrs, signed, err := dnsClient(env).Signed(ctx, name, dns.TypeTLSA)
	if err != nil {
		return nil, false, err
	}
	var out []*dns.TLSA
	for _, rr := range rrs {
		if t, ok := rr.(*dns.TLSA); ok {
			out = append(out, t)
		}
	}
	return out, signed, nil
}

var tlsaUsage = map[uint8]string{0: "PKIX-TA", 1: "PKIX-EE", 2: "DANE-TA", 3: "DANE-EE"}

func tlsaText(r *dns.TLSA) string {
	usage := tlsaUsage[r.Usage]
	if usage == "" {
		usage = strconv.Itoa(int(r.Usage))
	}
	data := r.Certificate
	if len(data) > 24 {
		data = data[:24] + "..."
	}
	return fmt.Sprintf("%s(%d) %d %d %s", usage, r.Usage, r.Selector, r.MatchingType, strings.ToLower(data))
}

// TLSAMatches reports whether a TLSA record matches the served chain (leaf
// first): end-entity usages (PKIX-EE, DANE-EE) match the leaf, trust anchor
// usages (PKIX-TA, DANE-TA) any other certificate in the chain or the
// anchors given (an issuer fetched through AIA). PKIX path validation for
// the PKIX usages is the certificate check's concern.
func TLSAMatches(r *dns.TLSA, served, anchors []*x509.Certificate) bool {
	var candidates []*x509.Certificate
	switch r.Usage {
	case 1, 3:
		candidates = served[:1]
	case 0, 2:
		candidates = append(append(candidates, served[1:]...), anchors...)
	default:
		return false
	}
	want := strings.ToLower(r.Certificate)
	for _, c := range candidates {
		var data []byte
		switch r.Selector {
		case 0:
			data = c.Raw
		case 1:
			data = c.RawSubjectPublicKeyInfo
		default:
			return false
		}
		var got string
		switch r.MatchingType {
		case 0:
			got = hex.EncodeToString(data)
		case 1:
			sum := sha256.Sum256(data)
			got = hex.EncodeToString(sum[:])
		case 2:
			sum := sha512.Sum512(data)
			got = hex.EncodeToString(sum[:])
		default:
			return false
		}
		if got == want {
			return true
		}
	}
	return false
}
