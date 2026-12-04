package tlscheck

import (
	"context"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/publicsuffix"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/tlsx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(MailTransport{}) }

const (
	ruleMailNoTransport    = "mail.no-transport-security"
	ruleMTASTSInvalid      = "mail.mta-sts.invalid"
	ruleMTASTSMXMismatch   = "mail.mta-sts.mx-mismatch"
	ruleMTASTSTesting      = "mail.mta-sts.testing"
	ruleTLSRPTMissing      = "mail.tls-rpt.missing"
	ruleTLSRPTInvalid      = "mail.tls-rpt.invalid"
	ruleMailDANEUnsigned   = "mail.dane.unsigned"
	mtaSTSMaxAge           = 31557600
	mailTransportCheckName = "mail.transport"
)

// MailTransport checks how a domain protects mail sent to it: MTA-STS (RFC
// 8461; the TXT record, and the policy fetched over HTTPS with the
// certificate validated as sending servers do), DANE TLSA records on its MX
// hosts (port 25, DNSSEC-signed), and TLS-RPT (RFC 8460) reporting. The
// domain is the target's registrable domain (or yawast tls --mail-domain);
// with yawast scan it is checked when it receives mail (has MX records),
// with yawast tls for SMTP targets.
type MailTransport struct{}

func (MailTransport) Meta() engine.Meta {
	return engine.Meta{
		ID:   mailTransportCheckName,
		Name: "Mail transport security (MTA-STS, DANE, TLS-RPT)",
		Description: "Checks the mail domain's MTA-STS policy, DANE records on its MX hosts, and TLS-RPT reporting, " +
			"which protect inbound SMTP from TLS stripping and interception.",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Passive,
		Tags:          []string{"mail", "dns"},
		Rules: []string{ruleMailNoTransport, ruleMTASTSInvalid, ruleMTASTSMXMismatch, ruleMTASTSTesting, ruleTLSRPTMissing,
			ruleTLSRPTInvalid, ruleMailDANEUnsigned},
		Observes: []string{"mail.mta-sts", "mail.tls-rpt", "mail.dane"},
	}
}

// mailDomain returns the domain to check, or "" when the check does not
// apply to this target.
func mailDomain(env *engine.Env) string {
	switch env.Target.Scheme {
	case "http", "https":
	case "smtp":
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

func (MailTransport) Run(ctx context.Context, env *engine.Env) error {
	domain := mailDomain(env)
	if domain == "" {
		return nil
	}
	c := dnsClient(env)
	rrs, err := c.Records(ctx, domain, dns.TypeMX)
	if err != nil {
		return nil
	}
	var mxs []string
	for _, rr := range rrs {
		if mx := strings.TrimSuffix(strings.ToLower(rr.(*dns.MX).Mx), "."); mx != "" {
			mxs = append(mxs, mx)
		}
	}
	if len(mxs) == 0 {
		return nil // no MX, or a null MX: the domain receives no mail
	}
	slices.Sort(mxs)
	if host := strings.ToLower(env.Target.Hostname()); env.Target.Scheme != "http" && env.Target.Scheme != "https" &&
		!slices.Contains(mxs, host) {
		env.Note(host + " is not an MX host of " + domain + "; its mail transport security was checked anyway (set --mail-domain for another domain)")
	}
	m := &mailRun{env: env, domain: domain, mxs: mxs}
	loc := finding.Location{URL: env.Target.String()}

	sts := m.mtaSTS(ctx, loc)
	dane := m.dane(ctx, loc)
	if !sts && !dane {
		env.Emit(finding.Finding{RuleID: ruleMailNoTransport, Confidence: finding.ConfidenceCertain, Location: loc,
			Evidence: finding.Evidence{Data: map[string]string{"domain": domain, "mx": strings.Join(mxs, ", ")}}})
	}
	m.tlsRPT(ctx, loc, sts || dane)
	return nil
}

type mailRun struct {
	env    *engine.Env
	domain string
	mxs    []string
}

func (m *mailRun) emit(rule string, loc finding.Location, data map[string]string) {
	data["domain"] = m.domain
	m.env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain, Location: loc, Evidence: finding.Evidence{Data: data}})
}

// txt returns the TXT records at name that start with prefix.
func (m *mailRun) txt(ctx context.Context, name, prefix string) []string {
	rrs, err := dnsClient(m.env).Records(ctx, name, dns.TypeTXT)
	if err != nil {
		return nil
	}
	var out []string
	for _, rr := range rrs {
		if s := strings.Join(rr.(*dns.TXT).Txt, ""); strings.HasPrefix(strings.ToLower(s), strings.ToLower(prefix)) {
			out = append(out, s)
		}
	}
	return out
}

// tagValues parses "k=v; k=v" records.
func tagValues(s string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(s, ";") {
		if k, v, ok := strings.Cut(strings.TrimSpace(part), "="); ok {
			out[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	return out
}

// mtaSTS checks the MTA-STS record and policy, reporting whether a usable
// policy (enforce or testing) is published.
func (m *mailRun) mtaSTS(ctx context.Context, loc finding.Location) bool {
	records := m.txt(ctx, "_mta-sts."+m.domain, "v=STSv1")
	if len(records) == 0 {
		return false
	}
	invalid := func(reason string) bool {
		m.emit(ruleMTASTSInvalid, loc, map[string]string{"reason": reason})
		m.env.Observe(finding.Observation{Kind: "mail.mta-sts", Subject: m.domain, Value: "invalid", Data: map[string]string{"reason": reason}})
		return false
	}
	if len(records) > 1 {
		return invalid("more than one v=STSv1 TXT record at _mta-sts." + m.domain)
	}
	id := tagValues(records[0])["id"]
	if id == "" {
		return invalid("the TXT record has no id")
	}
	policy, reason := m.fetchPolicy(ctx)
	if reason != "" {
		return invalid(reason)
	}
	if policy["version"] != "STSv1" {
		return invalid("the policy's version is not STSv1")
	}
	mode := policy["mode"]
	if mode != "enforce" && mode != "testing" && mode != "none" {
		return invalid("the policy's mode is missing or unknown: " + mode)
	}
	maxAge, err := strconv.Atoi(policy["max_age"])
	if err != nil || maxAge < 0 || maxAge > mtaSTSMaxAge {
		return invalid("the policy's max_age is missing or out of range")
	}
	patterns := strings.Fields(policy["mx"])
	m.env.Observe(finding.Observation{Kind: "mail.mta-sts", Subject: m.domain, Value: mode, Items: patterns,
		Data: map[string]string{"id": id, "max_age": policy["max_age"]}})
	if mode == "none" {
		return false
	}
	if len(patterns) == 0 {
		return invalid("the policy lists no mx patterns")
	}
	var uncovered []string
	for _, mx := range m.mxs {
		if !slices.ContainsFunc(patterns, func(p string) bool { return mxMatches(p, mx) }) {
			uncovered = append(uncovered, mx)
		}
	}
	if len(uncovered) > 0 {
		m.emit(ruleMTASTSMXMismatch, loc, map[string]string{"uncovered": strings.Join(uncovered, ", "), "patterns": strings.Join(patterns, " "), "mode": mode})
	}
	if mode == "testing" {
		m.emit(ruleMTASTSTesting, loc, map[string]string{"max_age": policy["max_age"]})
	}
	return true
}

// mxMatches applies an MTA-STS mx pattern: exact, or "*." matching one
// leftmost label.
func mxMatches(pattern, mx string) bool {
	pattern = strings.TrimSuffix(strings.ToLower(pattern), ".")
	if rest, ok := strings.CutPrefix(pattern, "*."); ok {
		label, suffix, found := strings.Cut(mx, ".")
		return found && label != "" && suffix == rest
	}
	return pattern == mx
}

// policyLocation returns where the MTA-STS policy for host is fetched from:
// the address to connect to and the URL. Tests replace it.
var policyLocation = func(host string) (addr, url string) {
	return net.JoinHostPort(host, "443"), "https://" + host + "/.well-known/mta-sts.txt"
}

// fetchPolicy fetches https://mta-sts.<domain>/.well-known/mta-sts.txt the
// way a sending server does: the certificate must be publicly trusted and
// cover the host, and redirects are not followed.
func (m *mailRun) fetchPolicy(ctx context.Context) (map[string]string, string) {
	host := "mta-sts." + m.domain
	addr, policyURL := policyLocation(host)
	state, err := m.env.HTTP.TLSHandshake(ctx, addr, clientConfig(host))
	if err != nil {
		return nil, "no HTTPS connection to " + host + ": " + err.Error()
	}
	if len(state.PeerCertificates) == 0 {
		return nil, host + " sent no certificate"
	}
	store, err := mozillaStore()
	if err != nil {
		return nil, err.Error()
	}
	leaf := state.PeerCertificates[0]
	switch {
	case !tlsx.Verify(state.PeerCertificates, store, nil).Trusted():
		return nil, "the certificate of " + host + " is not publicly trusted"
	case leaf.VerifyHostname(host) != nil:
		return nil, "the certificate of " + host + " does not cover the name"
	case time.Now().After(leaf.NotAfter):
		return nil, "the certificate of " + host + " has expired"
	}
	ex, err := m.env.HTTP.Get(ctx, policyURL)
	if err != nil {
		return nil, "the policy could not be fetched: " + err.Error()
	}
	if ex.Response.StatusCode != http.StatusOK {
		return nil, "the policy URL answered " + strconv.Itoa(ex.Response.StatusCode) + " (redirects are not followed)"
	}
	policy := map[string]string{}
	for _, line := range strings.Split(string(ex.Body), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if k == "mx" {
			policy["mx"] = strings.TrimSpace(policy["mx"] + " " + v)
			continue
		}
		policy[k] = v
	}
	return policy, ""
}

// dane checks TLSA records on the MX hosts (port 25), reporting whether
// every MX host has DNSSEC-signed records.
func (m *mailRun) dane(ctx context.Context, loc finding.Location) bool {
	all := true
	for _, mx := range m.mxs {
		name := "_25._tcp." + mx
		records, signed, err := tlsaRecords(ctx, m.env, name)
		if err != nil || len(records) == 0 {
			all = false
			m.env.Observe(finding.Observation{Kind: "mail.dane", Subject: mx, Value: "none"})
			continue
		}
		var items []string
		for _, r := range records {
			items = append(items, tlsaText(r))
		}
		value := "signed"
		if !signed {
			value, all = "unsigned", false
			m.emit(ruleMailDANEUnsigned, loc, map[string]string{"name": name, "records": strings.Join(items, "; ")})
		}
		m.env.Observe(finding.Observation{Kind: "mail.dane", Subject: mx, Value: value, Items: items})
	}
	return all
}

// tlsRPT checks the TLS reporting record; deployed says whether MTA-STS or
// DANE is in use, which makes reporting worth having.
func (m *mailRun) tlsRPT(ctx context.Context, loc finding.Location, deployed bool) {
	records := m.txt(ctx, "_smtp._tls."+m.domain, "v=TLSRPTv1")
	if len(records) == 0 {
		if deployed {
			m.emit(ruleTLSRPTMissing, loc, map[string]string{})
		}
		return
	}
	if len(records) > 1 {
		m.emit(ruleTLSRPTInvalid, loc, map[string]string{"reason": "more than one v=TLSRPTv1 TXT record"})
		return
	}
	rua := tagValues(records[0])["rua"]
	var uris []string
	for _, u := range strings.Split(rua, ",") {
		if u = strings.TrimSpace(u); strings.HasPrefix(u, "mailto:") || strings.HasPrefix(u, "https:") {
			uris = append(uris, u)
		}
	}
	if len(uris) == 0 {
		m.emit(ruleTLSRPTInvalid, loc, map[string]string{"reason": "no mailto: or https: report address (rua)", "record": records[0]})
		return
	}
	m.env.Observe(finding.Observation{Kind: "mail.tls-rpt", Subject: m.domain, Value: strings.Join(uris, ", "), Items: uris})
}
