package tlscheck

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/starttls"
	"github.com/adcaudill/yawast2/internal/tlsprobe"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// Implementation vulnerability checks. Each is a purpose-built probe that
// detects without exploiting (see internal/tlsprobe/vuln.go), and each is
// its own check so it can be excluded on its own. They run after tls.config
// and use its enumeration (or a short version check when it did not run).

func init() {
	engine.Register(Heartbleed{})
	engine.Register(CCSInjection{})
	engine.Register(Ticketbleed{})
	engine.Register(ROBOT{})
	engine.Register(PaddingOracle{})
	engine.Register(ALPACA{})
	engine.Register(Opossum{})
}

const (
	ruleHeartbleed    = "tls.heartbleed"
	ruleCCSInjection  = "tls.ccs-injection"
	ruleTicketbleed   = "tls.ticketbleed"
	ruleROBOT         = "tls.robot"
	rulePOODLETLS     = "tls.cbc.poodle-tls"
	rulePaddingOracle = "tls.cbc.padding-oracle"
	ruleALPACA        = "tls.alpaca"
	ruleOpossum       = "tls.opossum"
)

func vulnMeta(id, name, desc string, rules ...string) engine.Meta {
	return engine.Meta{ID: id, Name: name, Description: desc, Phase: engine.PhaseDiscovery, Intrusiveness: engine.Safe,
		Tags: []string{"tls"}, Rules: rules}
}

// vulnRun sets up a probe of the HTTPS target; ok is false when there is
// nothing to probe.
type vulnRun struct {
	env  *engine.Env
	addr string
	p    *tlsprobe.Prober
	res  *tlsprobe.Result
}

func startVuln(ctx context.Context, env *engine.Env) (*vulnRun, bool, error) {
	addr, serverName, ok := target(env)
	if !ok {
		return nil, false, nil
	}
	p, err := newProber(env, addr, serverName)
	if err != nil {
		return nil, false, err
	}
	res := scanResult(ctx, env, p)
	if len(res.Versions) == 0 {
		return nil, false, nil
	}
	return &vulnRun{env: env, addr: addr, p: p, res: res}, true, nil
}

func (r *vulnRun) emit(rule string, confidence finding.Confidence, highlight string, data map[string]string) {
	emit(r.env, finding.Finding{RuleID: rule, Confidence: confidence, Location: finding.Location{URL: siteURL(r.env, r.addr)},
		Evidence: finding.Evidence{Highlight: highlight, Data: data}})
}

// failed notes a probe that could not run, unless the server simply
// refused it (which the probes treat as not vulnerable).
func (r *vulnRun) failed(what string, err error) {
	if errors.Is(err, starttls.ErrRateLimited) {
		r.env.Note(rateLimitNote(what, err))
		return
	}
	var alert *tlsprobe.Alert
	if errors.As(err, &alert) || errors.Is(err, tlsprobe.ErrNoHandshake) {
		r.env.Log.Debug(what+": the server refused the probe", "err", err)
		return
	}
	r.env.Note(fmt.Sprintf("%s did not complete: %v", what, err))
}

func anySuite(tlsprobe.Suite) bool { return true }

// Heartbleed probes for CVE-2014-0160 without reading server memory.
type Heartbleed struct{}

func (Heartbleed) Meta() engine.Meta {
	return vulnMeta("tls.heartbleed", "Heartbleed", "Sends a heartbeat request whose claimed length covers only the "+
		"probe's own bytes: a vulnerable server echoes them, a patched one discards the request.", ruleHeartbleed)
}

func (Heartbleed) Run(ctx context.Context, env *engine.Env) error {
	r, ok, err := startVuln(ctx, env)
	if !ok {
		return err
	}
	v, suites := r.p.SuitesFor(r.res, anySuite)
	if v == 0 {
		return nil
	}
	applicable, vulnerable, err := r.p.Heartbleed(ctx, v, suites)
	switch {
	case err != nil:
		r.failed("the Heartbleed probe", err)
	case vulnerable:
		r.emit(ruleHeartbleed, finding.ConfidenceCertain, "", map[string]string{"version": tlsprobe.VersionName(v)})
	case !applicable:
		env.Log.Debug("heartbeat extension not supported; Heartbleed does not apply")
	}
	return nil
}

// CCSInjection probes for CVE-2014-0224.
type CCSInjection struct{}

func (CCSInjection) Meta() engine.Meta {
	return vulnMeta("tls.ccs-injection", "OpenSSL CCS injection", "Sends ChangeCipherSpec before the key exchange "+
		"and checks whether the server accepts it.", ruleCCSInjection)
}

func (CCSInjection) Run(ctx context.Context, env *engine.Env) error {
	r, ok, err := startVuln(ctx, env)
	if !ok {
		return err
	}
	v, suites := r.p.SuitesFor(r.res, anySuite)
	if v == 0 {
		return nil
	}
	vulnerable, reaction, err := r.p.CCSInjection(ctx, v, suites)
	switch {
	case err != nil:
		r.failed("the CCS injection probe", err)
	case vulnerable:
		r.emit(ruleCCSInjection, finding.ConfidenceFirm, "", map[string]string{"version": tlsprobe.VersionName(v),
			"reaction": reaction.String()})
	}
	return nil
}

// Ticketbleed probes for CVE-2016-9244.
type Ticketbleed struct{}

func (Ticketbleed) Meta() engine.Meta {
	return vulnMeta("tls.ticketbleed", "Ticketbleed", "Resumes a session from its ticket with a 1-byte session ID "+
		"and checks whether the server echoes 32 bytes.", ruleTicketbleed)
}

func (Ticketbleed) Run(ctx context.Context, env *engine.Env) error {
	r, ok, err := startVuln(ctx, env)
	if !ok {
		return err
	}
	v, _ := r.p.SuitesFor(r.res, anySuite)
	if v == 0 {
		return nil
	}
	sess, err := r.p.Handshake12(ctx, tlsprobe.Hello{Version: v, SessionTicket: true})
	if err != nil {
		env.Log.Debug("no handshake for Ticketbleed", "err", err)
		return nil
	}
	sess.Close()
	if sess.Ticket == nil {
		return nil // no tickets: Ticketbleed does not apply
	}
	vulnerable, err := r.p.Ticketbleed(ctx, sess.Version, sess.Suite, sess.Ticket)
	switch {
	case err != nil:
		r.failed("the Ticketbleed probe", err)
	case vulnerable:
		r.emit(ruleTicketbleed, finding.ConfidenceCertain, "", map[string]string{"version": tlsprobe.VersionName(sess.Version)})
	}
	return nil
}

// ROBOT checks RSA key exchange for a Bleichenbacher padding oracle.
type ROBOT struct{}

func (ROBOT) Meta() engine.Meta {
	return vulnMeta("tls.robot", "ROBOT (Bleichenbacher oracle)", "Compares the server's reactions to correctly and "+
		"incorrectly formatted RSA premaster secrets, when RSA key exchange is enabled.", ruleROBOT)
}

func (ROBOT) Run(ctx context.Context, env *engine.Env) error {
	r, ok, err := startVuln(ctx, env)
	if !ok {
		return err
	}
	v, suites := r.p.SuitesFor(r.res, func(s tlsprobe.Suite) bool { return s.KeyExchange == "RSA" })
	if v == 0 {
		return nil // no RSA key exchange: ROBOT does not apply
	}
	res, err := r.p.ROBOT(ctx, v, suites)
	switch {
	case err != nil:
		r.failed("the ROBOT probe", err)
	case res.Inconclusive:
		env.Note("ROBOT: the server's reactions to RSA premaster secrets varied between attempts; the result is inconclusive (" +
			reactions(res.Reactions) + ")")
	case res.Vulnerable:
		strength := "weak"
		if res.Strong {
			strength = "strong"
		}
		r.emit(ruleROBOT, finding.ConfidenceFirm, strength+" oracle", map[string]string{"oracle": strength,
			"version": tlsprobe.VersionName(v), "reactions": reactions(res.Reactions), "shortened": fmt.Sprint(res.Shortened)})
	}
	return nil
}

func reactions(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + ": " + m[k]
	}
	return strings.Join(parts, "; ")
}

// PaddingOracle checks CBC suites for padding oracles and POODLE-TLS.
type PaddingOracle struct{}

func (PaddingOracle) Meta() engine.Meta {
	return vulnMeta("tls.padding-oracle", "CBC padding oracles", "Sends malformed CBC records (bad MAC, bad padding, "+
		"padding without room for a MAC) and compares the server's reactions.", rulePOODLETLS, rulePaddingOracle)
}

func (PaddingOracle) Run(ctx context.Context, env *engine.Env) error {
	r, ok, err := startVuln(ctx, env)
	if !ok {
		return err
	}
	v, suites := r.p.SuitesFor(r.res, func(s tlsprobe.Suite) bool { return s.CBC && tlsprobe.Completable(s, tlsprobe.TLS12) })
	if v == 0 {
		return nil // no CBC suite the prober can complete
	}
	res, err := r.p.PaddingOracle(ctx, v, suites)
	if err != nil {
		var alert *tlsprobe.Alert
		if !errors.As(err, &alert) && !errors.Is(err, tlsprobe.ErrNoHandshake) && !strings.Contains(err.Error(), "cannot complete") {
			r.failed("the CBC padding probe", err)
		}
		return nil
	}
	data := map[string]string{"version": tlsprobe.VersionName(res.Version), "reactions": reactions(res.Reactions)}
	if reg, err := tlsprobe.Default(); err == nil {
		data["suite"] = reg.SuiteName(res.Suite)
	}
	switch {
	case res.Inconclusive:
		env.Note("CBC padding: the server's reactions were not consistent; the result is inconclusive (" + data["reactions"] + ")")
	case res.POODLETLS:
		r.emit(rulePOODLETLS, finding.ConfidenceCertain, "", data)
	}
	if res.Oracle {
		if res.Known != "" {
			data["matches"] = res.Known
		}
		r.emit(rulePaddingOracle, finding.ConfidenceFirm, res.Known, data)
	}
	return nil
}

// ALPACA checks whether the server enforces ALPN and SNI strictly.
type ALPACA struct{}

func (ALPACA) Meta() engine.Meta {
	return vulnMeta("tls.alpaca", "ALPACA (cross-protocol) protection", "Offers an unknown ALPN protocol and an "+
		"unknown server name, which a strict server rejects.", ruleALPACA)
}

func (ALPACA) Run(ctx context.Context, env *engine.Env) error {
	r, ok, err := startVuln(ctx, env)
	if !ok {
		return err
	}
	res := r.p.ALPACA(ctx, r.res)
	if res.StrictALPN == nil || res.StrictSNI == nil {
		return nil
	}
	if !*res.StrictALPN && !*res.StrictSNI {
		r.emit(ruleALPACA, finding.ConfidenceCertain, "", map[string]string{"strict_alpn": "false", "strict_sni": "false"})
	}
	return nil
}

// Opossum checks whether the HTTP port accepts an RFC 2817 upgrade to TLS.
type Opossum struct{}

func (Opossum) Meta() engine.Meta {
	m := vulnMeta("tls.opossum", "Opossum (HTTP upgrade to TLS)", "Sends an RFC 2817 Upgrade: TLS/1.0 request to "+
		"the HTTP port (port 80 for HTTPS targets) and checks for 101 Switching Protocols.", ruleOpossum)
	m.Phase = engine.PhaseAnalysis
	m.Tags = []string{"tls", "http"} // the HTTP port: not run by yawast tls
	return m
}

func (Opossum) Run(ctx context.Context, env *engine.Env) error {
	if env.Target.Scheme != "http" && env.Target.Scheme != "https" {
		return nil // a TLS service from yawast tls: no HTTP port to test
	}
	u := &url.URL{Scheme: "http", Host: env.Target.Host, Path: "/"}
	if env.Target.Scheme == "https" {
		u.Host = net.JoinHostPort(env.Target.Hostname(), "80")
	}
	raw := "GET / HTTP/1.1\r\nHost: " + u.Host + "\r\nUser-Agent: " + env.HTTP.UserAgent() +
		"\r\nUpgrade: TLS/1.0\r\nConnection: Upgrade\r\n\r\n"
	req := &http.Request{Method: http.MethodGet, URL: u, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{"Upgrade": {"TLS/1.0"}, "Connection": {"Upgrade"}}}
	ex, err := env.HTTP.SendRaw(ctx, u, []byte(raw), req)
	if err != nil {
		env.Log.Debug("no HTTP service for the Opossum check", "url", u.String(), "err", err)
		return nil
	}
	if ex.Response.StatusCode == http.StatusSwitchingProtocols {
		ev := ex.Evidence()
		ev.Highlight = "101 Switching Protocols"
		emit(env, finding.Finding{RuleID: ruleOpossum, Confidence: finding.ConfidenceCertain, Location: finding.Location{URL: u.String()},
			Evidence: ev})
	}
	return nil
}

// rateLimitNote explains a probe stopped by a server limiting connections
// (common for mail servers), and what to do about it.
func rateLimitNote(what string, err error) string {
	return what + " did not complete: " + err.Error() + ". Mail servers often limit new connections per minute; " +
		"rerun with a lower --rate (for example --rate 0.5) or run fewer checks at a time"
}
