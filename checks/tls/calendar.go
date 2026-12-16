package tlscheck

import (
	"crypto/x509"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/tlsx"
	"github.com/adcaudill/yawast2/internal/truststore"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const ruleCADistrustUpcoming = "tls.cert.ca-distrust-upcoming"

// lifetimeSteps are the CA/Browser Forum's coming limits on a publicly
// trusted certificate's validity (Baseline Requirements 6.3.2, ballot
// SC-081), and on reusing domain validation (4.2.1), as tlsx.MaxValidity
// applies them.
var lifetimeSteps = []struct {
	from       time.Time
	days       int
	reuseLabel string // the domain validation reuse period, when it matters
}{
	{time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC), 200, ""},
	{time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC), 100, ""},
	{time.Date(2029, 3, 15, 0, 0, 0, 0, time.UTC), 47, "domain validation can be reused for only 10 days, so renewals must validate almost every time"},
}

// calendar lists what will change for this certificate, and when: its own
// expiry and any CA certificate in the chain that expires before it, the
// CA/Browser Forum's shrinking lifetimes against its own, Chrome's
// distrust of P-256 CA keys, and a distrust date Mozilla has set for the
// chain's root (renewals from it after then won't be trusted, which is a
// finding of its own). The calendar is an observation, for the main
// certificate. Only dated, published changes are listed.
func (r *certRun) calendar(mozilla *truststore.Store) {
	if r.secondary {
		return
	}
	type event struct {
		at   time.Time
		what string
	}
	var events []event
	add := func(at time.Time, what string) {
		if at.After(r.now) {
			events = append(events, event{at, what})
		}
	}
	add(r.leaf.NotAfter, "the certificate expires")
	for i, c := range r.served[1:] {
		if c.NotAfter.Before(r.leaf.NotAfter) {
			add(c.NotAfter, fmt.Sprintf("%s expires, before the certificate does: the chain breaks then", label(i+1, c)))
		}
	}
	if r.public {
		days := int(tlsx.ValidityPeriod(r.leaf).Hours() / 24)
		for _, s := range lifetimeSteps {
			if days <= s.days {
				continue
			}
			what := fmt.Sprintf("publicly trusted certificates issued from then last at most %d days; this one lasts %d, so it "+
				"must be renewed at least every %d days (automate renewal)", s.days, days, s.days)
			if s.reuseLabel != "" {
				what += "; " + s.reuseLabel
			}
			add(s.from, what)
		}
		if r.env.Settings.StartTLS == "" && len(r.publicChains) > 0 && allThroughP256(r.publicChains) {
			add(tlsx.ChromeP256Distrust, "Chrome stops trusting CA keys on ECDSA P-256, which every chain to this certificate "+
				"goes through (tls.cert.p256-ca)")
		}
		r.caDistrust(mozilla, func(at time.Time, what string) { add(at, what) })
	}
	if len(events) == 0 {
		return
	}
	sort.Slice(events, func(i, j int) bool { return events[i].at.Before(events[j].at) })
	items := make([]string, len(events))
	for i, e := range events {
		items[i] = e.at.UTC().Format("2006-01-02") + ": " + e.what
	}
	next := events[0]
	value := fmt.Sprintf("next: %s (in %d days), %s", next.at.UTC().Format("2006-01-02"), int(next.at.Sub(r.now).Hours()/24),
		strings.SplitN(next.what, ";", 2)[0])
	r.env.Observe(finding.Observation{Kind: "tls.calendar", Subject: tlsx.Fingerprint(r.leaf), Value: value, Items: items})
}

// allThroughP256 reports whether every chain passes through a CA key on
// ECDSA P-256.
func allThroughP256(chains [][]*x509.Certificate) bool {
	for _, chain := range chains {
		hit := false
		for i, c := range chain {
			if i > 0 && tlsx.P256(c.PublicKey) {
				hit = true
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

// caDistrust reports a distrust date Mozilla has set, still to come, for
// the root of every chain to the certificate: certificates the CA issues
// after it won't be trusted, so the next renewal from it will fail.
func (r *certRun) caDistrust(mozilla *truststore.Store, add func(time.Time, string)) {
	var date time.Time
	var root string
	for _, chain := range r.publicChains {
		rt, ok := mozilla.Lookup(chain[len(chain)-1])
		if !ok || rt.Distrust().IsZero() || !rt.Distrust().After(r.now) {
			return // a chain to a root with no distrust to come
		}
		if date.IsZero() || rt.Distrust().After(date) {
			date, root = rt.Distrust(), rt.Name
		}
	}
	if date.IsZero() {
		return
	}
	add(date, "Mozilla stops trusting certificates "+root+" issues after this date: renewals from its CA after then fail")
	days := int(date.Sub(r.now).Hours() / 24)
	r.emit(ruleCADistrustUpcoming, label(0, r.leaf), root, finding.ConfidenceCertain, certData(r.leaf, map[string]string{
		"root": root, "distrust_after": date.Format("2006-01-02"), "days": strconv.Itoa(days),
		"how": "the certificate's chain ends at a root with a TLS distrust date still to come in Mozilla's root store (from the CCADB)",
	}))
}
