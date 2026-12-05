package mail

import (
	"context"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/mailx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(DMARC{}) }

const (
	ruleDMARCMissing      = "mail.dmarc.missing"
	ruleDMARCInvalid      = "mail.dmarc.invalid"
	ruleDMARCNotEnforcing = "mail.dmarc.not-enforcing"
	ruleDMARCSubWeaker    = "mail.dmarc.subdomain-weaker"
	ruleDMARCNoReports    = "mail.dmarc.no-reports"
	ruleDMARCReportsAuth  = "mail.dmarc.reports-unauthorized"
	ruleNoMailSpoofable   = "mail.no-mail.spoofable"
)

// DMARC checks the DMARC policy that applies to the domain (its own record,
// or its organizational domain's subdomain policy): missing, invalid, not
// enforcing, weaker for subdomains, and reports that go nowhere. A domain
// that neither receives nor sends mail (no MX, and an SPF policy that
// authorizes no one, or none) is checked instead for the records that stop
// it being spoofed: "v=spf1 -all" and p=reject.
type DMARC struct{}

func (DMARC) Meta() engine.Meta {
	return engine.Meta{
		ID:   "mail.dmarc",
		Name: "DMARC policy",
		Description: "Checks the mail domain's DMARC policy (missing, invalid, not enforcing, weaker for subdomains, reporting), " +
			"and that domains which send no mail say so.",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Passive,
		Tags:          []string{"mail", "dns", "spoofing"},
		Rules: []string{ruleDMARCMissing, ruleDMARCInvalid, ruleDMARCNotEnforcing, ruleDMARCSubWeaker, ruleDMARCNoReports,
			ruleDMARCReportsAuth, ruleNoMailSpoofable},
		Observes: []string{"mail.dmarc"},
	}
}

func (DMARC) Run(ctx context.Context, env *engine.Env) error {
	domain := mailx.Domain(env)
	if domain == "" {
		return nil
	}
	c := mailx.DNS(env)
	d, err := mailx.LookupDMARC(ctx, c, domain)
	if err != nil {
		env.Note("the DMARC record of " + domain + " could not be read: " + err.Error())
		return nil
	}
	ex := mailx.Lookup(ctx, c, domain)
	s, spfErr := mailx.EvaluateSPF(ctx, c, domain)
	loc := finding.Location{URL: env.Target.String()}
	emit := func(rule string, data map[string]string) {
		data["domain"] = domain
		if d.Record != "" {
			data["record"] = d.Record
			if d.Source != domain {
				data["record_at"] = "_dmarc." + d.Source
			}
		}
		env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain, Location: loc, Evidence: finding.Evidence{Data: data}})
	}
	observe(env, d)

	// A domain that neither receives nor sends mail (only decided when both
	// lookups worked).
	if ex.Err == nil && spfErr == nil && !ex.Receives() && (!s.Found || !s.Authorizes) {
		var missing []string
		if !s.Found || s.All != "-" || s.PermError() {
			missing = append(missing, `SPF "v=spf1 -all"`)
		}
		if !d.Found || d.Invalid != "" || d.Policy != "reject" || d.Pct != 100 {
			missing = append(missing, "DMARC p=reject")
		}
		if len(missing) > 0 {
			data := map[string]string{"missing": strings.Join(missing, ", ")}
			if !ex.Null {
				data["recommended"] = `a null MX ("0 .")`
			}
			emit(ruleNoMailSpoofable, data)
		}
		return nil
	}

	switch {
	case !d.Found:
		emit(ruleDMARCMissing, map[string]string{})
		return nil
	case d.Invalid != "":
		emit(ruleDMARCInvalid, map[string]string{"reason": d.Invalid})
		return nil
	}
	if d.Policy == "none" || d.Pct < 100 {
		emit(ruleDMARCNotEnforcing, map[string]string{"policy": d.Policy, "pct": strconv.Itoa(d.Pct)})
	}
	if d.Source == domain && d.SP != "" && mailx.Stronger(d.P, d.SP) {
		emit(ruleDMARCSubWeaker, map[string]string{"p": d.P, "sp": d.SP})
	}
	if len(d.RUA) == 0 {
		emit(ruleDMARCNoReports, map[string]string{})
	}
	if bad := mailx.UnauthorizedReports(ctx, c, d); len(bad) > 0 {
		emit(ruleDMARCReportsAuth, map[string]string{"addresses": strings.Join(bad, ", ")})
	}
	return nil
}

func observe(env *engine.Env, d *mailx.DMARC) {
	o := finding.Observation{Kind: "mail.dmarc", Subject: d.Domain, Value: "none"}
	if d.Found {
		o.Value = d.Policy
		if d.Invalid != "" {
			o.Value = "invalid"
		}
		o.Data = map[string]string{"record": d.Record, "record_at": "_dmarc." + d.Source}
		if d.Invalid == "" {
			o.Data["pct"] = strconv.Itoa(d.Pct)
			if len(d.RUA) > 0 {
				o.Data["rua"] = strings.Join(d.RUA, ", ")
			}
			if len(d.RUF) > 0 {
				o.Data["ruf"] = strings.Join(d.RUF, ", ")
			}
			for k, v := range map[string]string{"adkim": d.ADKIM, "aspf": d.ASPF, "sp": d.SP} {
				if v != "" {
					o.Data[k] = v
				}
			}
		}
	}
	env.Observe(o)
}
