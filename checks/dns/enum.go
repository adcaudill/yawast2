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
			if s.Target == "." {
				// RFC 2782: the service is decidedly not available here.
				items = append(items, "service explicitly not offered (target .)")
				continue
			}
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

	// Wildcard answers: what random labels resolve to, and the CNAME they
	// get. A wildcard CNAME to a deleted resource resolves to nothing, so
	// its target, not its addresses, is what gives it away (as it does for
	// a CDN's wildcard, usually a CNAME); a wildcard that rotates through a
	// pool of addresses is sampled again when a name's addresses are new.
	w := &wildcardSet{addrs: map[netip.Addr]bool{}, cnames: map[string]bool{}}
	var sample string // a name the wildcard answers for
	// probe looks up a random name; record adds its answers (callers hold
	// mu once the lookups run in parallel).
	type answer struct {
		name, cname string
		addrs       []netip.Addr
		ok          bool
	}
	probe := func() answer {
		name := strings.ToLower(inject.Letters(12)) + "." + root
		addrs := c.Addrs(ctx, name)
		target, hasC := c.CNAME(ctx, name)
		return answer{name: name, cname: target, addrs: addrs, ok: len(addrs) > 0 || hasC}
	}
	record := func(a answer) {
		if a.ok {
			w.add(a.addrs, a.cname)
			if sample == "" {
				sample = a.name
			}
		}
	}
	for range 2 {
		record(probe())
	}
	if w.any() {
		env.Note(fmt.Sprintf("*.%s has a wildcard record; names that only get its answers were ignored", root))
	}

	var mu sync.Mutex
	var found []string
	if sample != "" {
		// The wildcard itself, once: dns.takeover checks where it points.
		found = append(found, sample)
	}
	defer func() { engine.Append(env.KB, facts.Subdomains, found...) }()
	reprobes := 0
	parallel(ctx, wordlist.Subdomains(), func(label string) {
		name := strings.ToLower(label) + "." + root
		addrs := c.Addrs(ctx, name)
		target, hasC := c.CNAME(ctx, name)
		if len(addrs) == 0 && !hasC {
			return
		}
		mu.Lock()
		wild := w.matches(addrs, target, hasC)
		for !wild && w.any() && len(addrs) > 0 && reprobes < maxWildcardProbes {
			// Perhaps a part of the wildcard's pool not seen yet.
			reprobes++
			mu.Unlock()
			a := probe()
			mu.Lock()
			record(a)
			wild = w.matches(addrs, target, hasC)
			if !w.grew() {
				break
			}
		}
		if wild {
			mu.Unlock()
			return
		}
		found = append(found, name)
		mu.Unlock()
		if len(addrs) == 0 {
			// A CNAME that leads nowhere is kept: it may be dangling
			// (dns.takeover).
			env.Observe(finding.Observation{Kind: "dns.subdomain", Subject: name,
				Data: map[string]string{"cname": target, "resolves": "false"}})
			return
		}
		items := make([]string, len(addrs))
		for i, a := range addrs {
			items[i] = a.String()
		}
		data := map[string]string{}
		if hasC {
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

// maxWildcardProbes bounds the extra lookups of random names made to learn
// a wildcard's address pool.
const maxWildcardProbes = 8

// wildcardSet is what a wildcard record answers: addresses and CNAME
// targets. Callers synchronize.
type wildcardSet struct {
	addrs  map[netip.Addr]bool
	cnames map[string]bool
	size   int // len(addrs) at the last grew call
}

func (w *wildcardSet) add(addrs []netip.Addr, cname string) {
	for _, a := range addrs {
		w.addrs[a] = true
	}
	if cname != "" {
		w.cnames[strings.ToLower(strings.TrimSuffix(cname, "."))] = true
	}
}

func (w *wildcardSet) any() bool { return len(w.addrs) > 0 || len(w.cnames) > 0 }

// grew reports whether addresses were added since the last call.
func (w *wildcardSet) grew() bool {
	g := len(w.addrs) > w.size
	w.size = len(w.addrs)
	return g
}

// matches reports a name that gets only the wildcard's answers: its CNAME
// target, or addresses all among the wildcard's.
func (w *wildcardSet) matches(addrs []netip.Addr, cname string, hasC bool) bool {
	if hasC && w.cnames[strings.ToLower(strings.TrimSuffix(cname, "."))] {
		return true
	}
	if len(addrs) == 0 || len(w.addrs) == 0 {
		return false
	}
	return !slices.ContainsFunc(addrs, func(a netip.Addr) bool { return !w.addrs[a] })
}
