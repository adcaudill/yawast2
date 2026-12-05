// Package mailx holds what the mail checks share: which domain a scan's
// mail checks examine, its MX hosts, and parsers for SPF, DMARC, DKIM, and
// BIMI records.
package mailx

import (
	"context"
	"net"
	"sort"
	"strings"

	"github.com/miekg/dns"
	"golang.org/x/net/publicsuffix"

	"github.com/adcaudill/yawast2/internal/dnsx"
	"github.com/adcaudill/yawast2/internal/engine"
)

// Domain returns the mail domain a scan examines, or "" when mail checks do
// not apply to its target: --mail-domain (which yawast mail and yawast dns
// set to the domain given), or the target's registrable domain for websites
// and SMTP services.
func Domain(env *engine.Env) string {
	switch env.Target.Scheme {
	case "http", "https", "smtp":
	case "tls":
		if p := env.Target.Port(); p != "465" && p != "587" && p != "25" {
			return ""
		}
	default:
		return ""
	}
	if env.Settings.MailDomain != "" {
		return strings.TrimSuffix(strings.ToLower(env.Settings.MailDomain), ".")
	}
	host := strings.TrimSuffix(strings.ToLower(env.Target.Hostname()), ".")
	if net.ParseIP(host) != nil {
		return ""
	}
	root, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return ""
	}
	return root
}

// OrgDomain returns name's organizational (registrable) domain, or name.
func OrgDomain(name string) string {
	if root, err := publicsuffix.EffectiveTLDPlusOne(strings.TrimSuffix(strings.ToLower(name), ".")); err == nil {
		return root
	}
	return name
}

// DNS returns the scan's resolver.
func DNS(env *engine.Env) *dnsx.Client {
	if env.Settings.DNS != nil {
		return env.Settings.DNS
	}
	return dnsx.New(nil)
}

// MX is a mail exchanger.
type MX struct {
	Host       string // without the trailing dot
	Preference uint16
}

// Exchangers describes how a domain receives mail.
type Exchangers struct {
	MX   []MX // by preference, then name; without the null MX
	Null bool // a null MX ("0 ."; RFC 7505): the domain accepts no mail
	// Err is set when the MX query failed (not when there are none).
	Err error
}

// Receives reports whether the domain accepts mail at MX hosts.
func (e Exchangers) Receives() bool { return len(e.MX) > 0 }

// Lookup returns domain's MX records.
func Lookup(ctx context.Context, c *dnsx.Client, domain string) Exchangers {
	rrs, err := c.Records(ctx, domain, dns.TypeMX)
	if err != nil {
		return Exchangers{Err: err}
	}
	var e Exchangers
	for _, rr := range rrs {
		mx := rr.(*dns.MX)
		host := strings.TrimSuffix(strings.ToLower(mx.Mx), ".")
		if host == "" {
			e.Null = true
			continue
		}
		e.MX = append(e.MX, MX{Host: host, Preference: mx.Preference})
	}
	sort.Slice(e.MX, func(i, j int) bool {
		if e.MX[i].Preference != e.MX[j].Preference {
			return e.MX[i].Preference < e.MX[j].Preference
		}
		return e.MX[i].Host < e.MX[j].Host
	})
	return e
}

// TXT returns name's TXT records (each record's strings joined), and
// whether the name exists (false for NXDOMAIN).
func TXT(ctx context.Context, c *dnsx.Client, name string) (records []string, exists bool, err error) {
	resp, err := c.Query(ctx, name, dns.TypeTXT)
	if err != nil {
		return nil, false, err
	}
	for _, rr := range resp.Answer {
		if t, ok := rr.(*dns.TXT); ok {
			records = append(records, strings.Join(t.Txt, ""))
		}
	}
	return records, resp.Rcode != dns.RcodeNameError, nil
}

// Tags parses a tag=value list ("v=DMARC1; p=reject"), with tag names
// lowercased and whitespace trimmed; malformed parts are returned in bad.
func Tags(s string) (tags map[string]string, order []string, bad []string) {
	tags = map[string]string{}
	for _, part := range strings.Split(s, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		k = strings.ToLower(strings.TrimSpace(k))
		if !ok || k == "" {
			bad = append(bad, part)
			continue
		}
		if _, dup := tags[k]; !dup {
			order = append(order, k)
		}
		tags[k] = strings.TrimSpace(v)
	}
	return tags, order, bad
}
