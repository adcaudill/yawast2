package mail

import (
	"context"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/mailx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(SPF{}) }

const (
	ruleSPFMissing   = "mail.spf.missing"
	ruleSPFPermError = "mail.spf.permerror"
	ruleSPFPassAll   = "mail.spf.pass-all" //nolint:gosec // a rule ID, not a credential
	ruleSPFNeutral   = "mail.spf.neutral-all"
	ruleSPFSoftFail  = "mail.spf.softfail"
	ruleSPFPtr       = "mail.spf.ptr"
)

// SPF evaluates the domain's SPF policy as receivers do, following includes
// and redirects: missing, permanent errors (multiple records, syntax, over
// 10 DNS lookups or 2 void lookups, includes without a policy, loops), and
// how it treats other senders (+all, ?all, ~all). A domain that receives no
// mail and has no SPF is left to mail.dmarc, which checks it as a domain
// that sends no mail.
type SPF struct{}

func (SPF) Meta() engine.Meta {
	return engine.Meta{
		ID:   "mail.spf",
		Name: "SPF policy",
		Description: "Evaluates the mail domain's SPF policy across includes: missing, permanent errors (including more than " +
			"10 DNS lookups), and policies that let any sender pass.",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Passive,
		Tags:          []string{"mail", "dns", "spoofing"},
		Rules:         []string{ruleSPFMissing, ruleSPFPermError, ruleSPFPassAll, ruleSPFNeutral, ruleSPFSoftFail, ruleSPFPtr},
		Observes:      []string{"mail.spf"},
	}
}

func (SPF) Run(ctx context.Context, env *engine.Env) error {
	domain := mailx.Domain(env)
	if domain == "" {
		return nil
	}
	c := mailx.DNS(env)
	s, err := mailx.EvaluateSPF(ctx, c, domain)
	if err != nil {
		env.Note("the SPF record of " + domain + " could not be read: " + err.Error())
		return nil
	}
	loc := finding.Location{URL: env.Target.String()}
	emit := func(rule string, data map[string]string) {
		data["domain"] = domain
		if s.Record != "" {
			data["record"] = s.Record
		}
		env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain, Location: loc, Evidence: finding.Evidence{Data: data}})
	}
	if !s.Found {
		env.Observe(finding.Observation{Kind: "mail.spf", Subject: domain, Value: "none"})
		if mailx.Lookup(ctx, c, domain).Receives() {
			emit(ruleSPFMissing, map[string]string{})
		}
		return nil
	}

	data := map[string]string{"lookups": strconv.Itoa(s.Lookups), "void_lookups": strconv.Itoa(s.Voids), "all": allName(s.All)}
	if len(s.Includes) > 0 {
		data["includes"] = strings.Join(s.Includes, ", ")
	}
	env.Observe(finding.Observation{Kind: "mail.spf", Subject: domain, Value: s.Record, Data: data})

	var perm, failed []string
	for _, p := range s.Problems {
		switch p.Kind {
		case mailx.SPFMultiple, mailx.SPFSyntax, mailx.SPFTooMany, mailx.SPFVoids, mailx.SPFIncludeNone, mailx.SPFLoop:
			perm = append(perm, permDetail(p))
		case mailx.SPFLookupFailed:
			failed = append(failed, p.Detail)
		}
	}
	if len(failed) > 0 {
		env.Note("DNS queries for " + strings.Join(failed, ", ") + " failed while evaluating SPF; the lookup counts may be low")
	}
	if len(perm) > 0 {
		emit(ruleSPFPermError, map[string]string{"problems": strings.Join(perm, "; "), "lookups": strconv.Itoa(s.Lookups)})
	}
	for _, p := range s.Problems {
		switch p.Kind {
		case mailx.SPFPassAll:
			d := map[string]string{"all": "+all"}
			if p.Detail != domain {
				d["included_from"] = p.Detail
			}
			emit(ruleSPFPassAll, d)
		case mailx.SPFNeutralAll:
			if len(perm) == 0 {
				emit(ruleSPFNeutral, map[string]string{"all": allName(s.All)})
			}
		case mailx.SPFSoftFail:
			emit(ruleSPFSoftFail, map[string]string{"all": "~all"})
		case mailx.SPFPtr:
			emit(ruleSPFPtr, map[string]string{"term": p.Detail})
		}
	}
	return nil
}

func allName(q string) string {
	if q == "" {
		return "none"
	}
	return q + "all"
}

func permDetail(p mailx.SPFProblem) string {
	switch p.Kind {
	case mailx.SPFMultiple:
		return "more than one SPF record (" + p.Detail + ")"
	case mailx.SPFSyntax:
		return "invalid term " + p.Detail
	case mailx.SPFTooMany:
		return "more than 10 DNS-querying terms (" + p.Detail + ")"
	case mailx.SPFVoids:
		return "more than 2 lookups with no answer (" + p.Detail + ")"
	case mailx.SPFIncludeNone:
		return p.Detail + " has no SPF record"
	case mailx.SPFLoop:
		return "include or redirect loop at " + p.Detail
	}
	return p.Kind
}
