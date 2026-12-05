// Package mail checks a domain's mail configuration: its MX records, SPF,
// DMARC, and DKIM policies (from DNS), its MX hosts' SMTP service, and its
// mail client endpoints.
package mail

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/miekg/dns"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/mailx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(MX{}) }

const (
	ruleMXCNAME     = "mail.mx.cname"
	ruleMXIPLiteral = "mail.mx.ip-literal"
	ruleMXNoAddr    = "mail.mx.unresolvable"
	ruleMXDangling  = "mail.mx.dangling"
	ruleMXPrivate   = "mail.mx.private-address"
	ruleMXNullMixed = "mail.mx.null-mixed"
)

// MX checks the domain's MX records: hosts that are aliases, IP addresses,
// unresolvable (or in a domain that does not exist, which anyone may be
// able to register), or private; and a null MX mixed with others. Each MX
// host is recorded with its addresses and hosting provider.
type MX struct{}

func (MX) Meta() engine.Meta {
	return engine.Meta{
		ID:            "mail.mx",
		Name:          "MX records",
		Description:   "Checks the mail domain's MX hosts: aliases, IP addresses, unresolvable or dangling hosts, private addresses, and null MX use.",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Passive,
		Tags:          []string{"mail", "dns"},
		Rules:         []string{ruleMXCNAME, ruleMXIPLiteral, ruleMXNoAddr, ruleMXDangling, ruleMXPrivate, ruleMXNullMixed},
		Observes:      []string{"mail.mx"},
	}
}

func (MX) Run(ctx context.Context, env *engine.Env) error {
	domain := mailx.Domain(env)
	if domain == "" {
		return nil
	}
	c := mailx.DNS(env)
	ex := mailx.Lookup(ctx, c, domain)
	if ex.Err != nil {
		env.Note("the MX records of " + domain + " could not be read: " + ex.Err.Error())
		return nil
	}
	loc := finding.Location{URL: env.Target.String()}
	emit := func(rule, key string, data map[string]string) {
		data["domain"] = domain
		env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain, Location: loc, Key: key,
			Evidence: finding.Evidence{Data: data}})
	}
	switch {
	case ex.Null && ex.Receives():
		emit(ruleMXNullMixed, "", map[string]string{"mx": hosts(ex)})
	case ex.Null:
		env.Observe(finding.Observation{Kind: "mail.mx", Subject: domain, Value: "null MX",
			Data: map[string]string{"meaning": "the domain accepts no mail (RFC 7505)"}})
		return nil
	case !ex.Receives():
		data := map[string]string{"meaning": "no MX records"}
		if addrs := c.Addrs(ctx, domain); len(addrs) > 0 {
			data["meaning"] = "no MX records: senders deliver to the domain's own addresses (RFC 5321 section 5.1), " +
				"if a mail server answers there"
		}
		env.Observe(finding.Observation{Kind: "mail.mx", Subject: domain, Value: "none", Data: data})
		return nil
	}

	for _, mx := range ex.MX {
		data := map[string]string{"preference": strconv.Itoa(int(mx.Preference))}
		if p := mailx.Provider(mx.Host); p != "" {
			data["provider"] = p
		}
		obs := finding.Observation{Kind: "mail.mx", Subject: mx.Host, Value: strconv.Itoa(int(mx.Preference)), Data: data}
		if net.ParseIP(mx.Host) != nil {
			emit(ruleMXIPLiteral, mx.Host, map[string]string{"mx": mx.Host})
			env.Observe(obs)
			continue
		}
		if target, ok := c.CNAME(ctx, mx.Host); ok {
			emit(ruleMXCNAME, mx.Host, map[string]string{"mx": mx.Host, "cname": target})
			data["cname"] = target
		}
		addrs := c.Addrs(ctx, mx.Host)
		for _, a := range addrs {
			obs.Items = append(obs.Items, a.String())
		}
		switch {
		case len(addrs) == 0 && !exists(ctx, env, mailx.OrgDomain(mx.Host)):
			emit(ruleMXDangling, mx.Host, map[string]string{"mx": mx.Host, "missing_domain": mailx.OrgDomain(mx.Host)})
		case len(addrs) == 0:
			emit(ruleMXNoAddr, mx.Host, map[string]string{"mx": mx.Host})
		default:
			var private []string
			for _, a := range addrs {
				if !public(a) {
					private = append(private, a.String())
				}
			}
			if len(private) > 0 {
				emit(ruleMXPrivate, mx.Host, map[string]string{"mx": mx.Host, "addresses": strings.Join(private, ", ")})
			}
		}
		env.Observe(obs)
	}
	return nil
}

func hosts(ex mailx.Exchangers) string {
	var out []string
	for _, mx := range ex.MX {
		out = append(out, mx.Host)
	}
	return strings.Join(out, ", ")
}

// exists reports whether a domain exists (its NS query is not NXDOMAIN).
// Errors count as existing: only a definite answer says otherwise.
func exists(ctx context.Context, env *engine.Env, domain string) bool {
	resp, err := mailx.DNS(env).Query(ctx, domain, dns.TypeNS)
	return err != nil || resp.Rcode != dns.RcodeNameError
}

var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
}

// public reports whether a is a globally routable unicast address.
func public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}
