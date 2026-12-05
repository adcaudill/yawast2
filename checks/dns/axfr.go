package dnscheck

import (
	"context"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(ZoneTransfer{}) }

const ruleZoneTransfer = "dns.zone-transfer"

// axfrPort is the port zone transfers are asked on; tests replace it.
var axfrPort = "53"

// maxZoneNames bounds the names listed in the evidence.
const maxZoneNames = 20

// ZoneTransfer asks each of the domain's name servers for a zone transfer
// (AXFR). A server that sends the zone gives away every name in it:
// internal hosts, staging sites, and services an attacker would otherwise
// have to guess.
type ZoneTransfer struct{}

func (ZoneTransfer) Meta() engine.Meta {
	return engine.Meta{
		ID:            "dns.zone-transfer",
		Name:          "DNS zone transfer",
		Description:   "Asks each of the domain's name servers for a zone transfer (AXFR) and reports those that send it.",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Safe,
		Tags:          []string{"dns"},
		Rules:         []string{ruleZoneTransfer},
	}
}

func (ZoneTransfer) Run(ctx context.Context, env *engine.Env) error {
	_, root, ok := names(env)
	if !ok {
		return nil
	}
	c := client(env)
	nsRecords, err := c.Records(ctx, root, dns.TypeNS)
	if err != nil || len(nsRecords) == 0 {
		env.Note("no name servers found for " + root + "; zone transfers were not tried")
		return nil
	}
	for _, rr := range nsRecords {
		ns := strings.TrimSuffix(rr.(*dns.NS).Ns, ".")
		for _, addr := range c.Addrs(ctx, ns) {
			if err := ctx.Err(); err != nil {
				return err
			}
			records, ok := transfer(ctx, root, net.JoinHostPort(addr.String(), axfrPort))
			if !ok {
				continue
			}
			namesSeen := map[string]bool{}
			for _, r := range records {
				namesSeen[strings.TrimSuffix(strings.ToLower(r.Header().Name), ".")] = true
			}
			list := make([]string, 0, len(namesSeen))
			for n := range namesSeen {
				list = append(list, n)
			}
			sort.Strings(list)
			env.Emit(finding.Finding{
				RuleID: ruleZoneTransfer, Confidence: finding.ConfidenceCertain,
				Location: finding.Location{URL: "dns://" + ns + "/" + root},
				Key:      ns,
				Evidence: finding.Evidence{Payload: "AXFR " + root, Data: map[string]string{
					"nameserver": ns, "address": addr.String(), "records": strconv.Itoa(len(records)),
					"names": strconv.Itoa(len(list)), "example_names": strings.Join(list[:min(maxZoneNames, len(list))], ", "),
				}},
			})
			break // one address of each server is enough
		}
	}
	return nil
}

// transfer asks server for the zone, returning its records if it sent any
// beyond the SOA.
func transfer(ctx context.Context, zone, server string) ([]dns.RR, bool) {
	m := new(dns.Msg)
	m.SetAxfr(dns.Fqdn(zone))
	tr := &dns.Transfer{DialTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second}
	ch, err := tr.In(m, server)
	if err != nil {
		return nil, false
	}
	var out []dns.RR
	for env := range ch {
		if env.Error != nil || ctx.Err() != nil {
			break
		}
		out = append(out, env.RR...)
		if len(out) > 100000 {
			break
		}
	}
	for range ch { // drain
	}
	soa := 0
	for _, r := range out {
		if r.Header().Rrtype == dns.TypeSOA {
			soa++
		}
	}
	return out, len(out) > soa
}
