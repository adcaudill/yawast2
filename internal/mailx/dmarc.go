package mailx

import (
	"context"
	"net/mail"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/dnsx"
)

// DMARC is a domain's DMARC policy (RFC 7489).
type DMARC struct {
	Domain string // the domain checked
	// Source is the domain whose record applies: Domain, or its
	// organizational domain when Domain has none (then SP applies).
	Source  string
	Record  string
	Found   bool
	Invalid string // why the record is unusable ("" if it is valid)
	Policy  string // the policy that applies to Domain: none, quarantine, or reject
	P, SP   string // the record's p and sp
	Pct     int
	RUA     []string // aggregate report addresses
	RUF     []string // failure report addresses
	ADKIM   string   // r or s
	ASPF    string
}

// Enforcing reports whether the policy asks receivers to act on failures
// for all mail.
func (d *DMARC) Enforcing() bool {
	return d.Found && d.Invalid == "" && (d.Policy == "quarantine" || d.Policy == "reject") && d.Pct == 100
}

var policies = map[string]int{"none": 0, "quarantine": 1, "reject": 2}

// Stronger reports whether policy a is stronger than b.
func Stronger(a, b string) bool { return policies[a] > policies[b] }

// LookupDMARC fetches the DMARC policy that applies to domain.
func LookupDMARC(ctx context.Context, c *dnsx.Client, domain string) (*DMARC, error) {
	d := &DMARC{Domain: domain}
	rec, n, err := dmarcRecord(ctx, c, domain)
	if err != nil {
		return nil, err
	}
	d.Source = domain
	if n == 0 {
		if org := OrgDomain(domain); org != domain {
			if rec, n, err = dmarcRecord(ctx, c, org); err != nil {
				return nil, err
			}
			d.Source = org
		}
	}
	if n == 0 {
		return d, nil
	}
	d.Found, d.Record = true, rec
	if n > 1 {
		d.Invalid = strconv.Itoa(n) + " DMARC records (receivers then apply none)"
		return d, nil
	}
	tags, order, bad := Tags(rec)
	if len(order) == 0 || order[0] != "v" || tags["v"] != "DMARC1" {
		d.Invalid = "the record must start with v=DMARC1"
		return d, nil
	}
	if len(bad) > 0 {
		d.Invalid = "malformed tag: " + bad[0]
		return d, nil
	}
	d.P, d.SP = strings.ToLower(tags["p"]), strings.ToLower(tags["sp"])
	if _, ok := policies[d.P]; !ok {
		if d.P == "" {
			d.Invalid = "no p tag (policy)"
		} else {
			d.Invalid = "invalid policy p=" + tags["p"]
		}
		return d, nil
	}
	if d.SP != "" {
		if _, ok := policies[d.SP]; !ok {
			d.Invalid = "invalid subdomain policy sp=" + tags["sp"]
			return d, nil
		}
	}
	d.Policy = d.P
	if d.Source != domain && d.SP != "" {
		d.Policy = d.SP
	}
	d.Pct = 100
	if v, ok := tags["pct"]; ok {
		pct, err := strconv.Atoi(v)
		if err != nil || pct < 0 || pct > 100 {
			d.Invalid = "invalid pct=" + v
			return d, nil
		}
		d.Pct = pct
	}
	d.ADKIM, d.ASPF = strings.ToLower(tags["adkim"]), strings.ToLower(tags["aspf"])
	d.RUA, d.RUF = reportURIs(tags["rua"]), reportURIs(tags["ruf"])
	return d, nil
}

// dmarcRecord returns the DMARC record at _dmarc.domain, and how many there
// are.
func dmarcRecord(ctx context.Context, c *dnsx.Client, domain string) (string, int, error) {
	txts, _, err := TXT(ctx, c, "_dmarc."+domain)
	if err != nil {
		return "", 0, err
	}
	var recs []string
	for _, t := range txts {
		// Records meant as DMARC but with v=DMARC1 out of place are kept,
		// to be reported as invalid rather than missing.
		if strings.Contains(strings.ToLower(t), "v=dmarc1") {
			recs = append(recs, strings.TrimSpace(t))
		}
	}
	if len(recs) == 0 {
		return "", 0, nil
	}
	return recs[0], len(recs), nil
}

// reportURIs splits a rua or ruf value into URIs, without size limits
// ("mailto:a@example.com!10m").
func reportURIs(v string) []string {
	var out []string
	for _, u := range strings.Split(v, ",") {
		u = strings.TrimSpace(u)
		if i := strings.LastIndexByte(u, '!'); i > 0 {
			u = u[:i]
		}
		if u != "" {
			out = append(out, u)
		}
	}
	return out
}

// UnauthorizedReports returns the report URIs on other organizational
// domains that have not agreed to receive the domain's reports (RFC 7489
// section 7.1): receivers send them nothing.
func UnauthorizedReports(ctx context.Context, c *dnsx.Client, d *DMARC) []string {
	var out []string
	org := OrgDomain(d.Source)
	seen := map[string]bool{}
	for _, u := range append(append([]string{}, d.RUA...), d.RUF...) {
		addr, ok := strings.CutPrefix(strings.ToLower(u), "mailto:")
		if !ok {
			continue
		}
		a, err := mail.ParseAddress(addr)
		if err != nil {
			continue
		}
		_, host, _ := strings.Cut(a.Address, "@")
		if host == "" || OrgDomain(host) == org || seen[host] {
			continue
		}
		seen[host] = true
		txts, _, err := TXT(ctx, c, d.Source+"._report._dmarc."+host)
		if err != nil {
			continue
		}
		authorized := false
		for _, t := range txts {
			authorized = authorized || strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=dmarc1")
		}
		if !authorized {
			out = append(out, u)
		}
	}
	return out
}
