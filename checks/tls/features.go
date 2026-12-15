package tlscheck

import (
	"context"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/starttls"
	"github.com/adcaudill/yawast2/internal/tlsprobe"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Features{}) }

// Rule IDs.
const (
	ruleCompression       = "tls.compression"
	ruleInsecureReneg     = "tls.renegotiation.insecure"
	ruleClientReneg       = "tls.renegotiation.client"
	ruleNoEMS             = "tls.ems.missing"
	ruleEarlyData         = "tls.early-data"
	ruleHeartbeat         = "tls.heartbeat"
	ruleNPN               = "tls.npn"
	ruleNoFallbackSCSV    = "tls.protocol.no-fallback-scsv"
	ruleTLS13PKCS1SigAlg  = "tls.sigalg.tls13-pkcs1"
	featuresObservationID = "tls.features"
)

// Features checks protocol features: compression, secure and
// client-initiated renegotiation, extended master secret, TLS_FALLBACK_SCSV,
// heartbeat, NPN, ALPN, session resumption, TLS 1.3 tickets and early data,
// and PKCS#1 v1.5 signatures in TLS 1.3. Renegotiation, resumption, and
// early data need completed handshakes, which internal/tlsprobe drives
// itself (AES suites with RSA, DHE, or ECDHE key exchange). It runs after
// tls.config, using its enumeration, or a short version check of its own
// when tls.config does not run. Connections are direct, as for tls.config.
type Features struct{}

func (Features) Meta() engine.Meta {
	return engine.Meta{
		ID:   "tls.features",
		Name: "TLS protocol features",
		Description: "Checks compression, renegotiation, extended master secret, fallback protection, heartbeat, " +
			"NPN and ALPN, session resumption, and TLS 1.3 early data.",
		Phase:         engine.PhaseDiscovery,
		Intrusiveness: engine.Safe,
		Tags:          []string{"tls"},
		Rules: []string{ruleCompression, ruleInsecureReneg, ruleClientReneg, ruleNoEMS, ruleEarlyData, ruleHeartbeat,
			ruleNPN, ruleNoFallbackSCSV, ruleTLS13PKCS1SigAlg},
		Observes: []string{featuresObservationID, "tls.alpn"},
	}
}

func (Features) Run(ctx context.Context, env *engine.Env) error {
	addr, serverName, ok := target(env)
	if !ok {
		return nil
	}
	p, err := newProber(env, addr, serverName)
	if err != nil {
		return err
	}
	res := scanResult(ctx, env, p)
	if len(res.Versions) == 0 {
		return nil // tls.config (or the version check) found no TLS to test
	}
	f := p.Features(ctx, res)
	limited := false
	for _, u := range f.Unknown {
		if strings.Contains(u, starttls.ErrRateLimited.Error()) {
			limited = true
			continue
		}
		env.Note("TLS feature checks incomplete: " + u)
	}
	if limited {
		env.Note(rateLimitNote("some TLS feature checks", starttls.ErrRateLimited))
	}
	env.Log.Debug("TLS features", "handshakes", p.Handshakes)

	emit := func(rule, highlight string, data map[string]string) {
		emit(env, finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain, Location: finding.Location{URL: siteURL(env, addr)},
			Evidence: finding.Evidence{Highlight: highlight, Data: data}})
	}
	legacy := map[string]string{"version": tlsprobe.VersionName(f.Legacy)}
	if yes(f.Compression) {
		emit(ruleCompression, "DEFLATE", legacy)
	}
	if no(f.SecureRenegotiation) {
		emit(ruleInsecureReneg, "", legacy)
	}
	if yes(f.ClientRenegotiation) {
		emit(ruleClientReneg, "", legacy)
	}
	if no(f.EMS) && f.Legacy == tlsprobe.TLS12 {
		emit(ruleNoEMS, "", legacy)
	}
	if no(f.FallbackSCSV) {
		emit(ruleNoFallbackSCSV, "", nil)
	}
	if yes(f.Heartbeat) {
		emit(ruleHeartbeat, "", legacy)
	}
	if yes(f.NPN) {
		emit(ruleNPN, "", map[string]string{"protocols": strings.Join(f.NPNProtocols, ", ")})
	}
	if yes(f.EarlyData) {
		emit(ruleEarlyData, "", map[string]string{"max_early_data": strconv.FormatUint(uint64(f.MaxEarlyData), 10)})
	}
	if f.PKCS1SigAlg13 != 0 {
		reg, _ := tlsprobe.Default()
		name := reg.SigSchemeName(f.PKCS1SigAlg13)
		emit(ruleTLS13PKCS1SigAlg, name, map[string]string{"signature_algorithm": name})
	}

	if f.ALPNChecked {
		protos := f.ALPN
		value := strings.Join(protos, ", ")
		if len(protos) == 0 {
			value = "none"
		}
		env.Observe(finding.Observation{Kind: "tls.alpn", Subject: addr, Value: value, Items: protos})
	}
	env.Observe(finding.Observation{Kind: featuresObservationID, Subject: addr, Value: featureSummary(f), Data: featureData(f)})
	return nil
}

func yes(b *bool) bool { return b != nil && *b }
func no(b *bool) bool  { return b != nil && !*b }

// featureSummary is a one-line description of resumption support.
func featureSummary(f *tlsprobe.Features) string {
	var parts []string
	if yes(f.SessionIDResumption) {
		parts = append(parts, "session ID resumption")
	}
	if yes(f.TicketResumption) {
		parts = append(parts, "ticket resumption")
	}
	if yes(f.Resumption13) {
		parts = append(parts, "TLS 1.3 resumption")
	}
	if len(parts) == 0 {
		return "no session resumption"
	}
	return strings.Join(parts, ", ")
}

func featureData(f *tlsprobe.Features) map[string]string {
	data := map[string]string{}
	set := func(k string, b *bool) {
		if b != nil {
			data[k] = strconv.FormatBool(*b)
		}
	}
	if f.Legacy != 0 {
		data["tested_version"] = tlsprobe.VersionName(f.Legacy)
	}
	set("compression", f.Compression)
	set("secure_renegotiation", f.SecureRenegotiation)
	set("client_renegotiation", f.ClientRenegotiation)
	set("extended_master_secret", f.EMS)
	set("fallback_scsv", f.FallbackSCSV)
	set("heartbeat", f.Heartbeat)
	set("npn", f.NPN)
	set("session_id_resumption", f.SessionIDResumption)
	set("session_tickets", f.TicketIssued)
	set("ticket_resumption", f.TicketResumption)
	if yes(f.TicketIssued) {
		data["ticket_lifetime_hint"] = strconv.FormatUint(uint64(f.TicketLifetime), 10)
	}
	set("tls13_tickets", f.Tickets13)
	set("tls13_resumption", f.Resumption13)
	if yes(f.Tickets13) {
		data["tls13_ticket_lifetime"] = strconv.FormatUint(uint64(f.Ticket13Lifetime), 10)
		data["max_early_data"] = strconv.FormatUint(uint64(f.MaxEarlyData), 10)
	}
	set("early_data", f.EarlyData)
	return data
}

// newProber returns a prober that connects directly to addr, with a HEAD
// request as the data that prompts servers to answer after a handshake.
func newProber(env *engine.Env, addr, serverName string) (*tlsprobe.Prober, error) {
	p, err := tlsprobe.New(dialer(env, addr), serverName)
	if err != nil {
		return nil, err
	}
	switch {
	case env.Target.Scheme == "https":
		p.AppData = []byte("HEAD / HTTP/1.1\r\nHost: " + env.Target.Host + "\r\nUser-Agent: " + env.HTTP.UserAgent() +
			"\r\nConnection: close\r\n\r\n")
	case env.Settings.StartTLS != "":
		p.AppData = starttls.AppData(env.Settings.StartTLS)
	}
	return p, nil
}

// scanResult returns tls.config's enumeration or, when it did not run, a
// short check of the supported versions.
func scanResult(ctx context.Context, env *engine.Env, p *tlsprobe.Prober) *tlsprobe.Result {
	if res, ok := engine.Get(env.KB, facts.TLSScan); ok && res != nil {
		return res
	}
	return p.Versions(ctx)
}
