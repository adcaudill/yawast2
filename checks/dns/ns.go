package dnscheck

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/miekg/dns"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const (
	ruleNSSingle      = "dns.ns.single"
	ruleNSSameNetwork = "dns.ns.same-network"
)

func init() { engine.Register(NameServers{}) }

// NameServers checks the fault tolerance of the domain's authoritative
// name service: at least two name servers (RFC 1034 §4.1, RFC 2182), not
// all in one subnet (an IPv4 /24, an IPv6 /48), where one outage or one
// misrouted prefix takes them all down. Name servers in one autonomous
// system are common and usually fine (large anycast providers), so the
// networks are an observation, not a finding.
type NameServers struct{}

func (NameServers) Meta() engine.Meta {
	return engine.Meta{
		ID:            "dns.ns",
		Name:          "Name server redundancy",
		Description:   "Checks that the domain has at least two name servers, and that they aren't all in one subnet.",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Passive,
		Tags:          []string{"dns"},
		Rules:         []string{ruleNSSingle, ruleNSSameNetwork},
		Observes:      []string{"dns.record"},
	}
}

func (NameServers) Run(ctx context.Context, env *engine.Env) error {
	_, root, ok := names(env)
	if !ok {
		return nil
	}
	c := client(env)
	rrs, err := c.Records(ctx, root, dns.TypeNS)
	if err != nil {
		env.Note("no DNS server answered the NS query for " + root + "; name server redundancy was not checked")
		return nil
	}
	var servers []string
	for _, rr := range rrs {
		if ns, ok := rr.(*dns.NS); ok {
			servers = append(servers, strings.TrimSuffix(strings.ToLower(ns.Ns), "."))
		}
	}
	sort.Strings(servers)
	if len(servers) == 0 {
		return nil
	}
	db := owners(env)
	nets := map[string]bool{}
	var items []string
	resolved := 0
	for _, s := range servers {
		addrs := c.Addrs(ctx, s)
		var parts []string
		for _, a := range addrs {
			nets[subnet(a)] = true
			p := a.String()
			if db != nil {
				if info, ok := db.Lookup(a); ok && info.ASN != 0 {
					p += fmt.Sprintf(" (AS%d %s)", info.ASN, info.Name)
				}
			}
			parts = append(parts, p)
		}
		if len(addrs) > 0 {
			resolved++
		}
		items = append(items, s+": "+orNoAddress(parts))
	}
	env.Observe(finding.Observation{Kind: "dns.record", Subject: root, Value: "NS", Items: items})
	loc := finding.Location{URL: siteRoot(env)}
	switch {
	case len(servers) == 1:
		env.Emit(finding.Finding{RuleID: ruleNSSingle, Confidence: finding.ConfidenceCertain, Location: loc, Key: root,
			Evidence: finding.Evidence{Highlight: servers[0], Data: map[string]string{"name_servers": strings.Join(items, "; ")}}})
	case resolved >= 2 && len(nets) == 1:
		var only string
		for n := range nets {
			only = n
		}
		env.Emit(finding.Finding{RuleID: ruleNSSameNetwork, Confidence: finding.ConfidenceCertain, Location: loc, Key: root,
			Evidence: finding.Evidence{Highlight: only, Data: map[string]string{"name_servers": strings.Join(items, "; "),
				"subnet": only}}})
	}
	return nil
}

// subnet is the /24 (IPv4) or /48 (IPv6) an address is in.
func subnet(a netip.Addr) string {
	bits := 48
	if a.Unmap().Is4() {
		a, bits = a.Unmap(), 24
	}
	p, _ := a.Prefix(bits)
	return p.String()
}

func orNoAddress(parts []string) string {
	if len(parts) == 0 {
		return "no address"
	}
	return strings.Join(parts, ", ")
}
