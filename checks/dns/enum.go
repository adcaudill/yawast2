package dnscheck

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/miekg/dns"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/wordlist"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() {
	engine.Register(SRV{})
	engine.Register(Subdomains{})
}

const enumWorkers = 8

// parallel calls fn for each name with a few queries in flight.
func parallel(ctx context.Context, names []string, fn func(string)) {
	work := make(chan string)
	var wg sync.WaitGroup
	for range enumWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range work {
				fn(n)
			}
		}()
	}
	for _, n := range names {
		if ctx.Err() != nil {
			break
		}
		work <- n
	}
	close(work)
	wg.Wait()
}

// SRV looks up common SRV services at the registrable domain: yawast-ng's
// list of 775, plus about 45 widely published services it lacked (SIP,
// XMPP, LDAP, Kerberos, autodiscover, mail submission). Opt-in: one query
// per name.
type SRV struct{}

func (SRV) Meta() engine.Meta {
	return engine.Meta{
		ID:            "dns.srv",
		Name:          "SRV records",
		Description:   "Looks up about 820 common SRV service names at the domain. Off by default: one query each.",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Safe,
		OptIn:         true,
		Tags:          []string{"dns"},
		Observes:      []string{"dns.record"},
	}
}

func (SRV) Run(ctx context.Context, env *engine.Env) error {
	_, root, ok := names(env)
	if !ok {
		return nil
	}
	c, db := client(env), owners(env)
	parallel(ctx, wordlist.SRV(), func(svc string) {
		name := svc + "." + root
		rrs, err := c.Records(ctx, name, dns.TypeSRV)
		if err != nil || len(rrs) == 0 {
			return
		}
		var items []string
		for _, rr := range rrs {
			s := rr.(*dns.SRV)
			items = append(items, fmt.Sprintf("%d %d %d %s", s.Priority, s.Weight, s.Port,
				describe(ctx, c, db, strings.TrimSuffix(s.Target, "."))))
		}
		env.Observe(finding.Observation{Kind: "dns.record", Subject: name, Value: "SRV", Items: items})
	})
	return ctx.Err()
}

// Subdomains looks up common subdomain labels (yawast-ng's list of 2,354)
// under the registrable domain. Names that only match a wildcard record
// (the domain answers random labels too) are not reported. Opt-in: about
// two queries per name (three for names that do not resolve, to keep those
// with a CNAME, which may be dangling). Names found are shared
// (facts.Subdomains) with dns.takeover.
type Subdomains struct{}

func (Subdomains) Meta() engine.Meta {
	return engine.Meta{
		ID:            "dns.subdomains",
		Name:          "Subdomain enumeration",
		Description:   "Looks up 2,354 common subdomain names under the domain, ignoring wildcard answers. Off by default.",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Safe,
		OptIn:         true,
		Tags:          []string{"dns"},
		Observes:      []string{"dns.subdomain"},
	}
}

func (Subdomains) Run(ctx context.Context, env *engine.Env) error {
	_, root, ok := names(env)
	if !ok {
		return nil
	}
	c, db := client(env), owners(env)

	// Wildcard answers: what random labels resolve to.
	wildcard := map[netip.Addr]bool{}
	for range 2 {
		for _, a := range c.Addrs(ctx, strings.ToLower(inject.Letters(12))+"."+root) {
			wildcard[a] = true
		}
	}
	if len(wildcard) > 0 {
		env.Note(fmt.Sprintf("*.%s has a wildcard record; names that resolve only to its addresses were ignored", root))
	}

	var mu sync.Mutex
	var found []string
	defer func() { engine.Append(env.KB, facts.Subdomains, found...) }()
	parallel(ctx, wordlist.Subdomains(), func(label string) {
		name := strings.ToLower(label) + "." + root
		addrs := c.Addrs(ctx, name)
		if len(addrs) == 0 {
			// A CNAME that leads nowhere is kept: it may be dangling
			// (dns.takeover).
			if target, ok := c.CNAME(ctx, name); ok {
				mu.Lock()
				found = append(found, name)
				mu.Unlock()
				env.Observe(finding.Observation{Kind: "dns.subdomain", Subject: name,
					Data: map[string]string{"cname": target, "resolves": "false"}})
			}
			return
		}
		mu.Lock()
		found = append(found, name)
		mu.Unlock()
		if len(wildcard) > 0 && !slices.ContainsFunc(addrs, func(a netip.Addr) bool { return !wildcard[a] }) {
			return
		}
		items := make([]string, len(addrs))
		for i, a := range addrs {
			items[i] = a.String()
		}
		data := map[string]string{}
		if target, ok := c.CNAME(ctx, name); ok {
			data["cname"] = target
		}
		if db != nil && public(addrs[0]) {
			if info, ok := db.Lookup(addrs[0]); ok {
				data["asn"], data["as_name"] = fmt.Sprintf("AS%d", info.ASN), info.Name
			}
		}
		env.Observe(finding.Observation{Kind: "dns.subdomain", Subject: name, Items: items, Data: data})
	})
	return ctx.Err()
}
