package mail

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/mailx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(DKIM{}) }

const (
	ruleDKIMBroken  = "mail.dkim.key-broken"
	ruleDKIM1024    = "mail.dkim.key-1024"
	ruleDKIMSHA1    = "mail.dkim.sha1"
	ruleDKIMTesting = "mail.dkim.testing"
	ruleDKIMInvalid = "mail.dkim.invalid"
)

// dkimWorkers is how many selectors are queried at once.
const dkimWorkers = 8

// DKIM looks for the domain's DKIM keys at common selectors (and those given
// with --dkim-selector), since selectors cannot be listed, and checks each
// key found: size, SHA-1-only, testing mode, and validity. Finding none is
// not a finding.
type DKIM struct{}

func (DKIM) Meta() engine.Meta {
	return engine.Meta{
		ID:   "mail.dkim",
		Name: "DKIM keys",
		Description: "Finds DKIM keys at common selectors (and --dkim-selector) and checks their size, hash algorithms, " +
			"and testing mode.",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Passive,
		Tags:          []string{"mail", "dns"},
		Rules:         []string{ruleDKIMBroken, ruleDKIM1024, ruleDKIMSHA1, ruleDKIMTesting, ruleDKIMInvalid},
		Observes:      []string{"mail.dkim"},
	}
}

func (DKIM) Run(ctx context.Context, env *engine.Env) error {
	domain := mailx.Domain(env)
	if domain == "" {
		return nil
	}
	c := mailx.DNS(env)
	given := env.Settings.DKIMSelectors
	selectors := append(slices.Clone(given), mailx.Selectors...)
	// A wildcard TXT record answers every selector: only the given ones can
	// be trusted then.
	if recs, _, err := mailx.TXT(ctx, c, "yawast-"+strings.ToLower(inject.Letters(10))+"._domainkey."+domain); err == nil && len(recs) > 0 {
		env.Note("every DKIM selector of " + domain + " answers (a wildcard record), so only selectors given with --dkim-selector were checked")
		selectors = given
	}
	selectors = slices.Compact(selectors)

	type result struct {
		selector string
		records  []string
	}
	results := make([]result, len(selectors))
	work := make(chan int)
	var wg sync.WaitGroup
	for range dkimWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range work {
				recs, _, err := mailx.TXT(ctx, c, selectors[i]+"._domainkey."+domain)
				if err == nil {
					results[i] = result{selectors[i], recs}
				}
			}
		}()
	}
	for i := range selectors {
		work <- i
	}
	close(work)
	wg.Wait()

	loc := finding.Location{URL: env.Target.String()}
	found := 0
	for _, r := range results {
		for _, rec := range r.records {
			if !strings.Contains(rec, "p=") && !strings.Contains(strings.ToUpper(rec), "DKIM1") {
				continue // not a key record (some selectors hold other TXT data)
			}
			found++
			name := r.selector + "._domainkey." + domain
			k := mailx.ParseDKIM(rec)
			value := k.Type + " " + strconv.Itoa(k.Bits)
			switch {
			case k.Invalid != "":
				value = "invalid"
			case k.Revoked:
				value = "revoked"
			}
			data := map[string]string{"selector": r.selector}
			if k.Testing {
				data["testing"] = "true"
			}
			if len(k.Hashes) > 0 {
				data["hashes"] = strings.Join(k.Hashes, ":")
			}
			env.Observe(finding.Observation{Kind: "mail.dkim", Subject: name, Value: value, Data: data})
			emit := func(rule string, extra map[string]string) {
				d := map[string]string{"selector": r.selector, "domain": domain, "record_name": name}
				for k, v := range extra {
					d[k] = v
				}
				env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain, Location: loc, Key: r.selector,
					Evidence: finding.Evidence{Data: d}})
			}
			switch {
			case k.Invalid != "":
				emit(ruleDKIMInvalid, map[string]string{"reason": k.Invalid})
				continue
			case k.Revoked:
				continue
			case k.Type == "rsa" && k.Bits < 1024:
				emit(ruleDKIMBroken, map[string]string{"bits": strconv.Itoa(k.Bits)})
			case k.Type == "rsa" && k.Bits < 2048:
				emit(ruleDKIM1024, map[string]string{"bits": strconv.Itoa(k.Bits)})
			}
			if k.SHA1Only() {
				emit(ruleDKIMSHA1, map[string]string{"hashes": strings.Join(k.Hashes, ":")})
			}
			if k.Testing {
				emit(ruleDKIMTesting, map[string]string{})
			}
		}
	}
	if found == 0 && len(selectors) > 0 {
		env.Observe(finding.Observation{Kind: "mail.dkim", Subject: domain, Value: "none found",
			Items: selectors, Data: map[string]string{"meaning": "no key at these selectors; DKIM may still be used with others " +
				"(add them with --dkim-selector)"}})
	}
	return nil
}
