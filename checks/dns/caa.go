package dnscheck

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/miekg/dns"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() {
	engine.Register(CAA{})
	engine.Register(DNSSEC{})
}

const (
	ruleCAAMissing    = "dns.caa.missing"
	ruleDNSSECMissing = "dns.dnssec.missing"
)

// CAA finds the CAA records that govern certificate issuance for the
// target's host name (RFC 8659): the first name, climbing from the host name
// toward the top-level domain, that has CAA records. Resolvers follow
// CNAMEs, as the RFC specifies. If no name has any, issuance is unrestricted.
type CAA struct{}

func (CAA) Meta() engine.Meta {
	return engine.Meta{
		ID:            "dns.caa",
		Name:          "CAA records",
		Description:   "Finds the CAA records that apply to the host name (RFC 8659) and reports when there are none.",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Passive,
		Tags:          []string{"dns", "tls"},
		Rules:         []string{ruleCAAMissing},
		Observes:      []string{"dns.record"},
	}
}

func (CAA) Run(ctx context.Context, env *engine.Env) error {
	host, _, ok := names(env)
	if !ok {
		return nil
	}
	c := client(env)
	var checked, failed []string
	answered := false
	for name := host; name != ""; {
		resp, err := c.Query(ctx, name, dns.TypeCAA)
		checked = append(checked, name)
		if err == nil {
			answered = true
			var items []string
			for _, rr := range resp.Answer {
				if caa, ok := rr.(*dns.CAA); ok {
					items = append(items, fmt.Sprintf("%d %s %q", caa.Flag, caa.Tag, caa.Value))
				}
			}
			if len(items) > 0 {
				env.Observe(finding.Observation{Kind: "dns.record", Subject: name, Value: "CAA", Items: items,
					Data: map[string]string{"applies_to": host}})
				return nil
			}
		} else if ctx.Err() == nil {
			failed = append(failed, name)
		}
		_, parent, found := strings.Cut(name, ".")
		if !found {
			break
		}
		name = parent
	}
	if !answered {
		env.Note("no DNS server answered the CAA queries; CAA was not checked")
		return nil
	}
	if len(failed) > 0 {
		// RFC 8659: a CA must not issue when the lookup fails, so the domain
		// isn't open to any CA, though not by design either.
		env.Note("the CAA query for " + strings.Join(failed, ", ") + " failed; certificate authorities refuse to " +
			"issue when it does, so missing CAA records were not reported (resolvers that mishandle CAA can cause this)")
		return nil
	}
	env.Emit(finding.Finding{
		RuleID:     ruleCAAMissing,
		Confidence: finding.ConfidenceCertain,
		Location:   finding.Location{URL: siteRoot(env), Method: http.MethodGet},
		Key:        host,
		Evidence:   finding.Evidence{Data: map[string]string{"checked": strings.Join(checked, ", ")}},
	})
	return nil
}

func siteRoot(env *engine.Env) string {
	u := *env.Target
	u.Path, u.RawPath, u.RawQuery, u.Fragment = "/", "", "", ""
	return u.String()
}

// DNSSEC reports domains that publish no DNSKEY records, and records the
// keys of those that do.
type DNSSEC struct{}

func (DNSSEC) Meta() engine.Meta {
	return engine.Meta{
		ID:            "dns.dnssec",
		Name:          "DNSSEC",
		Description:   "Checks whether the domain publishes DNSKEY records (DNSSEC).",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Passive,
		Tags:          []string{"dns"},
		Rules:         []string{ruleDNSSECMissing},
		Observes:      []string{"dns.record"},
	}
}

func (DNSSEC) Run(ctx context.Context, env *engine.Env) error {
	_, root, ok := names(env)
	if !ok {
		return nil
	}
	rrs, err := client(env).Records(ctx, root, dns.TypeDNSKEY)
	if err != nil {
		env.Note("no DNS server answered the DNSKEY query; DNSSEC was not checked")
		return nil
	}
	if len(rrs) == 0 {
		env.Emit(finding.Finding{
			RuleID:     ruleDNSSECMissing,
			Confidence: finding.ConfidenceFirm,
			Location:   finding.Location{URL: siteRoot(env), Method: http.MethodGet},
			Key:        root,
			Evidence:   finding.Evidence{Data: map[string]string{"domain": root}},
		})
		return nil
	}
	var items []string
	for _, rr := range rrs {
		k := rr.(*dns.DNSKEY)
		role := "ZSK"
		if k.Flags&dns.SEP != 0 {
			role = "KSK"
		}
		items = append(items, fmt.Sprintf("%s flags=%d algorithm=%s", role, k.Flags, dns.AlgorithmToString[k.Algorithm]))
	}
	env.Observe(finding.Observation{Kind: "dns.record", Subject: root, Value: "DNSKEY", Items: items})
	return nil
}
