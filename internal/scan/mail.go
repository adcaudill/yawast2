package scan

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/adcaudill/yawast2/internal/dnsx"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/mailx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// mxParallel is how many MX hosts are scanned at once.
const mxParallel = 2

// mxPort is the port MX hosts are scanned on (a variable for tests).
var mxPort = "25"

// MXCheck keeps the checks yawast mail runs against each MX host: those
// that test SMTP servers, and the TLS checks (without HTTP or DNS-only
// ones).
func MXCheck(m engine.Meta) bool {
	return slices.Contains(m.Tags, "smtp") ||
		(slices.Contains(m.Tags, "tls") && !slices.Contains(m.Tags, "http") && !strings.HasPrefix(m.ID, "dns.") &&
			!slices.Contains(m.Tags, "mail-client"))
}

// mxPart is the scan of one MX host.
type mxPart struct {
	host string
	cfg  engine.Config
}

// prepareMX adds a scan per MX host of the domain to a mail plan: the
// selected MX checks (only the SMTP ones for hosted providers, unless
// --mx-tls all), up to --max-mx hosts, each set of addresses once, and only
// hosts the policy allows.
func prepareMX(ctx context.Context, plan *Plan, mxChecks []engine.Check, v Values, pol Policy, domain string) {
	c := plan.Config.Settings.DNS
	if c == nil {
		c = dnsx.New(nil)
	}
	ex := mailx.Lookup(ctx, c, domain)
	if ex.Err != nil || !ex.Receives() {
		return // mail.mx reports the domain's MX records
	}
	mode := v.String("mx-tls")
	limit := v.Int("max-mx")
	seen := map[string]string{} // address set -> host
	for _, mx := range ex.MX {
		if len(plan.mx) >= limit {
			plan.notes = append(plan.notes, fmt.Sprintf("only the first %d MX hosts were scanned (--max-mx)", limit))
			break
		}
		if !pol.Allows(mx.Host) {
			plan.notes = append(plan.notes, mx.Host+" was not scanned: it is not an allowed target")
			continue
		}
		addrs := c.Addrs(ctx, mx.Host)
		if len(addrs) == 0 {
			continue // mail.mx reports it
		}
		var keys []string
		for _, a := range addrs {
			keys = append(keys, a.String())
		}
		sort.Strings(keys)
		key := strings.Join(keys, ",")
		if first, ok := seen[key]; ok {
			plan.notes = append(plan.notes, mx.Host+" has the same addresses as "+first+", which was scanned")
			continue
		}
		seen[key] = mx.Host

		checks := mxChecks
		provider := mailx.Provider(mx.Host)
		if mailx.OrgDomain(mx.Host) == mailx.OrgDomain(domain) {
			provider = "" // the provider's own domain: its MX hosts are its own to configure
		}
		if mode == "none" || (mode != "all" && provider != "") {
			checks = slices.DeleteFunc(slices.Clone(mxChecks), func(c engine.Check) bool { return !slices.Contains(c.Meta().Tags, "smtp") })
			if provider != "" && mode != "none" {
				plan.notes = append(plan.notes, mx.Host+" is run by "+provider+": its SMTP service was checked, but not its TLS "+
					"configuration, which the provider manages (--mx-tls all checks it)")
			}
		}
		if len(checks) == 0 {
			continue
		}
		cfg := plan.Config
		addr := net.JoinHostPort(mx.Host, mxPort)
		cfg.Target = &url.URL{Scheme: "smtp", Host: addr}
		cfg.Checks, cfg.Skipped, cfg.TargetRedirect = checks, nil, nil
		cfg.Label = addr
		cfg.Settings.StartTLS = "smtp"
		cfg.Settings.MailDomain = domain
		plan.mx = append(plan.mx, mxPart{host: mx.Host, cfg: cfg})
	}
}

// eventFilter passes events through, except the scan.start and scan.done
// of each part: the combined scan has one of each.
type eventFilter struct {
	obs     engine.Observer
	started bool
	mu      sync.Mutex
}

func (f *eventFilter) OnEvent(e finding.Event) {
	if f.obs == nil {
		return
	}
	switch e.Type {
	case finding.EventScanStart:
		f.mu.Lock()
		first := !f.started
		f.started = true
		f.mu.Unlock()
		if !first {
			return
		}
	case finding.EventScanDone:
		return
	}
	f.obs.OnEvent(e)
}

// runMail runs a mail plan: the domain's checks, then each MX host's, and
// combines the reports.
func (p *Plan) runMail(ctx context.Context, obs engine.Observer) (*finding.Report, error) {
	filter := &eventFilter{obs: obs}
	cfg := p.Config
	cfg.Observer = filter
	rep, err := engine.Run(ctx, cfg)
	if err != nil || len(p.mx) == 0 {
		addNotes(rep, p.notes)
		finishEvent(obs, rep)
		return rep, err
	}

	adjust := certSeverity(rep)
	parts := p.mx
	if reachable := p.port25(ctx); !reachable {
		p.notes = append(p.notes, "port 25 of the MX hosts could not be reached from this network (outbound port 25 is "+
			"blocked on many networks, including most cloud and residential ones), so their SMTP service and TLS were not checked")
		parts = nil
	}
	reports := make([]*finding.Report, len(parts))
	errs := make([]error, len(parts))
	sem := make(chan struct{}, mxParallel)
	var wg sync.WaitGroup
	for i, part := range parts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			c := part.cfg
			c.Observer = filter
			c.Adjust = adjust
			reports[i], errs[i] = engine.Run(ctx, c)
		}()
	}
	wg.Wait()
	for i, r := range reports {
		if r != nil {
			merge(rep, r)
		}
		if errs[i] != nil && err == nil {
			err = errs[i]
		}
	}
	addNotes(rep, p.notes)
	finishEvent(obs, rep)
	return rep, err
}

// port25 reports whether any MX host's port 25 accepts connections.
func (p *Plan) port25(ctx context.Context) bool {
	for _, part := range p.mx {
		dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		conn, err := part.cfg.HTTP.DialDirect(dctx, part.cfg.Target.Host)
		cancel()
		if err == nil {
			_ = conn.Close()
			return true
		}
	}
	return false
}

func finishEvent(obs engine.Observer, rep *finding.Report) {
	if obs == nil || rep == nil {
		return
	}
	stats := rep.Stats
	obs.OnEvent(finding.Event{Type: finding.EventScanDone, Time: rep.FinishedAt, Stats: &stats})
}

// merge adds part's results to rep.
func merge(rep, part *finding.Report) {
	seen := map[string]bool{}
	for _, f := range rep.Findings {
		seen[f.Fingerprint] = true
	}
	for _, f := range part.Findings {
		if !seen[f.Fingerprint] {
			seen[f.Fingerprint] = true
			rep.Findings = append(rep.Findings, f)
		}
	}
	type obsKey struct{ kind, subject, value string }
	have := map[obsKey]bool{}
	for _, o := range rep.Observations {
		have[obsKey{o.Kind, o.Subject, o.Value}] = true
	}
	for _, o := range part.Observations {
		if k := (obsKey{o.Kind, o.Subject, o.Value}); !have[k] {
			have[k] = true
			rep.Observations = append(rep.Observations, o)
		}
	}
	rep.Checks = append(rep.Checks, part.Checks...)
	rules := map[string]bool{}
	for _, r := range rep.Rules {
		rules[r.ID] = true
	}
	for _, r := range part.Rules {
		if !rules[r.ID] {
			rules[r.ID] = true
			rep.Rules = append(rep.Rules, r)
		}
	}
	sort.Slice(rep.Rules, func(i, j int) bool { return rep.Rules[i].ID < rep.Rules[j].ID })
	for _, d := range part.DataSources {
		if !slices.Contains(rep.DataSources, d) {
			rep.DataSources = append(rep.DataSources, d)
		}
	}
	if part.Incomplete != "" && rep.Incomplete == "" {
		rep.Incomplete = part.Incomplete
	}
	if part.FinishedAt.After(rep.FinishedAt) {
		rep.FinishedAt = part.FinishedAt
	}
	rep.Stats.Requests += part.Stats.Requests
	rep.Stats.OutOfScope += part.Stats.OutOfScope
	rep.Stats.BySev = map[string]int{}
	rep.Stats.Suppressed, rep.Stats.Unchanged = 0, 0
	for _, f := range rep.Findings {
		rep.Stats.BySev[f.Severity.String()]++
		if f.Suppression != nil {
			rep.Stats.Suppressed++
		}
		if f.BaselineState == finding.BaselineUnchanged {
			rep.Stats.Unchanged++
		}
	}
}

// addNotes attaches the plan's notes to the mail.mx result, or recon.root's (or the first).
func addNotes(rep *finding.Report, notes []string) {
	if rep == nil || len(notes) == 0 || len(rep.Checks) == 0 {
		return
	}
	i := slices.IndexFunc(rep.Checks, func(c finding.CheckResult) bool { return c.ID == "mail.mx" && c.Target == "" })
	if i < 0 {
		i = slices.IndexFunc(rep.Checks, func(c finding.CheckResult) bool { return c.ID == "recon.root" })
	}
	if i < 0 {
		i = 0
	}
	rep.Checks[i].Notes = append(rep.Checks[i].Notes, notes...)
}

// validationRules are the certificate findings that matter only when the
// certificate is validated: senders validate MX certificates only when the
// domain's MTA-STS policy is in enforce mode (DANE validates against TLSA
// records instead, which tls.dane checks).
var validationRules = map[string]bool{
	"tls.cert.expired": true, "tls.cert.not-yet-valid": true, "tls.cert.expiring": true, "tls.cert.hostname-mismatch": true,
	"tls.cert.no-san": true, "tls.cert.untrusted": true, "tls.cert.distrusted-ca": true, "tls.cert.incomplete-chain": true,
	"tls.cert.chain-issues": true, "tls.cert.validity-too-long": true, "tls.cert.ct-missing": true,
	"tls.cert.no-revocation-info": true, "tls.cert.must-staple": true, "tls.cert.precertificate": true,
	"tls.cert.usage": true, "tls.cert.revoked": true,
}

// certSeverity returns the Adjust function for MX scans, given the domain's
// report: certificate validation findings keep their severity when the
// MTA-STS policy enforces, and are informational otherwise.
func certSeverity(domain *finding.Report) func(*finding.Finding) {
	mode := "none"
	for _, o := range domain.Observations {
		if o.Kind == "mail.mta-sts" {
			mode = o.Value
		}
	}
	return func(f *finding.Finding) {
		if !validationRules[f.RuleID] {
			return
		}
		if f.Evidence.Data == nil {
			f.Evidence.Data = map[string]string{}
		}
		if mode == "enforce" {
			f.Evidence.Data["severity_context"] = "the domain's MTA-STS policy is in enforce mode: senders that apply it " +
				"will not deliver mail to this host"
			return
		}
		f.Severity = finding.SeverityInfo
		f.Evidence.Data["severity_context"] = "informational: senders do not validate MX certificates unless the domain's " +
			"MTA-STS policy is in enforce mode (it is " + mode + "); DANE validates against TLSA records instead"
	}
}
