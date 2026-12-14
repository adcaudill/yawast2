package dnscheck

import (
	"context"
	"fmt"
	"strings"

	"github.com/miekg/dns"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Records{}) }

const ruleNoECH = "dns.ech.missing"

// Records records the target host name's addresses (with reverse DNS and
// network owner) and HTTPS record (with any Encrypted Client Hello
// configuration), and the TXT, MX, and NS records of the host name and its
// registrable domain, as observations.
type Records struct{}

func (Records) Meta() engine.Meta {
	return engine.Meta{
		ID:   "dns.records",
		Name: "DNS records",
		Description: "Records the host's addresses (reverse DNS, network owner) and the TXT, MX, and NS records " +
			"of the host and its domain.",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Passive,
		Tags:          []string{"dns"},
		Observes:      []string{"dns.address", "dns.record"},
		Rules:         []string{ruleNoECH},
	}
}

func (Records) Run(ctx context.Context, env *engine.Env) error {
	host, root, ok := names(env)
	if !ok {
		env.Log.Debug("target is not a domain name; DNS checks skipped")
		return nil
	}
	c := client(env)
	if env.HTTP != nil && env.HTTP.Proxy() != nil {
		env.Note("DNS queries go to the resolvers (" + strings.Join(c.Servers, ", ") + ") directly; they cannot pass through --proxy")
	}
	if c.Source == "fallback" {
		env.Note("the system's DNS resolvers could not be read; using " + strings.Join(c.Servers, ", ") + " (set --dns-server)")
	}
	db := owners(env)

	rrs, err := c.Records(ctx, host, dns.TypeHTTPS)
	ech := false
	if err == nil && len(rrs) > 0 {
		o := httpsRecord(host, rrs)
		ech = o.Data["ech"] == "true"
		env.Observe(o)
	}
	// Without an ECH configuration, the name a browser connects to crosses
	// the network in the clear (TLS's server name indication).
	if err == nil && !ech && strings.EqualFold(env.Target.Scheme, "https") {
		how := "the host has no HTTPS record"
		if len(rrs) > 0 {
			how = "the host's HTTPS record has no ech parameter"
		}
		env.Emit(finding.Finding{RuleID: ruleNoECH, Confidence: finding.ConfidenceFirm, Location: finding.Location{URL: env.Target.String()},
			Key: host, Evidence: finding.Evidence{Data: map[string]string{"host": host, "how": how}}})
	}
	if target, ok := c.CNAME(ctx, host); ok {
		env.Observe(finding.Observation{Kind: "dns.record", Subject: host, Value: "CNAME", Items: []string{target}})
	}
	for _, a := range c.Addrs(ctx, host) {
		env.Observe(finding.Observation{Kind: "dns.address", Subject: host, Value: a.String(), Data: addrData(ctx, c, db, a)})
	}

	domains := []string{host}
	if root != host {
		domains = append(domains, root)
	}
	for _, name := range domains {
		if rrs, err := c.Records(ctx, name, dns.TypeTXT); err == nil && len(rrs) > 0 {
			var items []string
			for _, rr := range rrs {
				items = append(items, strings.Join(rr.(*dns.TXT).Txt, ""))
			}
			env.Observe(finding.Observation{Kind: "dns.record", Subject: name, Value: "TXT", Items: items})
		}
		if rrs, err := c.Records(ctx, name, dns.TypeMX); err == nil && len(rrs) > 0 {
			var items []string
			for _, rr := range rrs {
				mx := rr.(*dns.MX)
				if mx.Mx == "." {
					items = append(items, fmt.Sprintf("%d . (null MX: the domain accepts no mail)", mx.Preference))
					continue
				}
				items = append(items, fmt.Sprintf("%d %s", mx.Preference, describe(ctx, c, db, strings.TrimSuffix(mx.Mx, "."))))
			}
			env.Observe(finding.Observation{Kind: "dns.record", Subject: name, Value: "MX", Items: items})
		}
	}
	if rrs, err := c.Records(ctx, root, dns.TypeNS); err == nil && len(rrs) > 0 {
		var items []string
		for _, rr := range rrs {
			items = append(items, describe(ctx, c, db, strings.TrimSuffix(rr.(*dns.NS).Ns, ".")))
		}
		env.Observe(finding.Observation{Kind: "dns.record", Subject: root, Value: "NS", Items: items})
	}
	return nil
}

// httpsRecord describes the host's HTTPS (SVCB) records (RFC 9460): the
// ALPN protocols advertised (h3 for HTTP/3), and whether an Encrypted
// Client Hello configuration is published, which lets clients hide the
// name they connect to.
func httpsRecord(host string, rrs []dns.RR) finding.Observation {
	o := finding.Observation{Kind: "dns.record", Subject: host, Value: "HTTPS", Data: map[string]string{"ech": "false"}}
	for _, rr := range rrs {
		h, ok := rr.(*dns.HTTPS)
		if !ok {
			continue
		}
		text := strings.TrimPrefix(h.String(), h.Hdr.String())
		for _, kv := range h.Value {
			switch v := kv.(type) {
			case *dns.SVCBECHConfig:
				o.Data["ech"] = "true"
				text = strings.Replace(text, `ech="`+v.String()+`"`, "ech=(configuration)", 1)
				text = strings.Replace(text, "ech="+v.String(), "ech=(configuration)", 1)
			case *dns.SVCBAlpn:
				o.Data["alpn"] = strings.Join(v.Alpn, ",")
			}
		}
		o.Items = append(o.Items, text)
	}
	return o
}
