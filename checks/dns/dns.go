// Package dnscheck contains the DNS checks: records and network owners of
// the target's host name, CAA, DNSSEC, and opt-in SRV and subdomain
// enumeration. They query resolvers (the system's, or --dns-server), not the
// target, and they skip targets given as IP addresses.
package dnscheck

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/adcaudill/yawast2/internal/asn"
	"github.com/adcaudill/yawast2/internal/dnsx"
	"github.com/adcaudill/yawast2/internal/engine"
)

// names returns the target's host name and its registrable domain (the
// public suffix plus one label, e.g. example.co.uk), or ok=false for IP
// addresses and names without a registrable domain.
func names(env *engine.Env) (host, root string, ok bool) {
	host = strings.TrimSuffix(strings.ToLower(env.Target.Hostname()), ".")
	if net.ParseIP(host) != nil {
		return "", "", false
	}
	root, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return "", "", false
	}
	return host, root, true
}

func client(env *engine.Env) *dnsx.Client {
	if env.Settings.DNS != nil {
		return env.Settings.DNS
	}
	return dnsx.New(nil)
}

// owners returns the ASN table, recording it as a data source, or nil.
func owners(env *engine.Env) *asn.DB {
	db := env.Settings.ASN
	if db == nil {
		var err error
		if db, err = asn.Embedded(); err != nil {
			env.Log.Warn("ASN data unavailable", "err", err)
			return nil
		}
	}
	env.UseData(db.Source)
	return db
}

func public(a netip.Addr) bool {
	return !a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsUnspecified() && !a.IsMulticast()
}

// addrData describes an address: reverse DNS and network owner.
func addrData(ctx context.Context, c *dnsx.Client, db *asn.DB, a netip.Addr) map[string]string {
	data := map[string]string{}
	if ptr := c.PTR(ctx, a); ptr != "" {
		data["ptr"] = ptr
	}
	if !public(a) {
		data["private"] = "true"
		return data
	}
	if db != nil {
		if info, ok := db.Lookup(a); ok {
			data["asn"] = fmt.Sprintf("AS%d", info.ASN)
			data["as_name"] = info.Name
			data["country"] = info.Country
		}
	}
	// What's known about the address elsewhere, as yawast-ng linked.
	data["shodan"] = "https://www.shodan.io/host/" + a.String()
	data["censys"] = "https://search.censys.io/hosts/" + a.String()
	return data
}

// describe resolves a server name (an MX, NS, or SRV target) to
// "name (address; ASn owner)".
func describe(ctx context.Context, c *dnsx.Client, db *asn.DB, name string) string {
	addrs := c.Addrs(ctx, name)
	if len(addrs) == 0 {
		return name
	}
	parts := []string{addrs[0].String()}
	if db != nil && public(addrs[0]) {
		if info, ok := db.Lookup(addrs[0]); ok {
			parts = append(parts, info.String())
		}
	}
	return name + " (" + strings.Join(parts, "; ") + ")"
}
