package mail

import (
	"context"
	"strconv"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/mailx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(BIMI{}) }

const (
	ruleBIMIInvalid = "mail.bimi.invalid"
	ruleBIMIDMARC   = "mail.bimi.dmarc-not-enforcing"
)

// BIMI records the domain's BIMI record (brand logo for authenticated mail),
// and reports one that is invalid or that clients ignore because DMARC does
// not enforce.
type BIMI struct{}

func (BIMI) Meta() engine.Meta {
	return engine.Meta{
		ID:            "mail.bimi",
		Name:          "BIMI record",
		Description:   "Records the mail domain's BIMI record, and reports one that is invalid or ignored for want of an enforcing DMARC policy.",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Passive,
		Tags:          []string{"mail", "dns"},
		Rules:         []string{ruleBIMIInvalid, ruleBIMIDMARC},
		Observes:      []string{"mail.bimi"},
	}
}

func (BIMI) Run(ctx context.Context, env *engine.Env) error {
	domain := mailx.Domain(env)
	if domain == "" {
		return nil
	}
	c := mailx.DNS(env)
	b, err := mailx.LookupBIMI(ctx, c, domain)
	if err != nil || !b.Found {
		return nil
	}
	data := map[string]string{"record": b.Record}
	if b.Logo != "" {
		data["logo"] = b.Logo
	}
	if b.VMC != "" {
		data["certificate"] = b.VMC
	}
	env.Observe(finding.Observation{Kind: "mail.bimi", Subject: "default._bimi." + domain, Value: b.Logo, Data: data})
	loc := finding.Location{URL: env.Target.String()}
	if b.Invalid != "" {
		env.Emit(finding.Finding{RuleID: ruleBIMIInvalid, Confidence: finding.ConfidenceCertain, Location: loc,
			Evidence: finding.Evidence{Data: map[string]string{"domain": domain, "record": b.Record, "reason": b.Invalid}}})
		return nil
	}
	if d, err := mailx.LookupDMARC(ctx, c, domain); err == nil && !d.Enforcing() {
		env.Emit(finding.Finding{RuleID: ruleBIMIDMARC, Confidence: finding.ConfidenceCertain, Location: loc,
			Evidence: finding.Evidence{Data: map[string]string{"domain": domain, "dmarc_policy": d.Policy, "pct": strconv.Itoa(d.Pct)}}})
	}
	return nil
}
