// Package tlscheck contains the TLS checks. They connect to the target
// directly, never through --proxy: an intercepting proxy would terminate the
// TLS under test.
package tlscheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/starttls"
	"github.com/adcaudill/yawast2/internal/tlsprobe"
	"github.com/adcaudill/yawast2/internal/tlsx"
	"github.com/adcaudill/yawast2/internal/truststore"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Certificate{}) }

// Rule IDs.
const (
	ruleExpired       = "tls.cert.expired"
	ruleNotYetValid   = "tls.cert.not-yet-valid"
	ruleExpiring      = "tls.cert.expiring"
	ruleMismatch      = "tls.cert.hostname-mismatch"
	ruleNoSAN         = "tls.cert.no-san"
	ruleUntrusted     = "tls.cert.untrusted"
	ruleDistrusted    = "tls.cert.distrusted-ca"
	rulePlatformTrust = "tls.cert.platform-trust"
	ruleIncomplete    = "tls.cert.incomplete-chain"
	ruleChainIssues   = "tls.cert.chain-issues"
	ruleWeakKey       = "tls.cert.weak-key"
	ruleROCA          = "tls.cert.roca"
	ruleDebianWeak    = "tls.cert.debian-weak-key"
	ruleSigBroken     = "tls.cert.signature-broken"
	ruleSigWeak       = "tls.cert.signature-weak"
	ruleValidity      = "tls.cert.validity-too-long"
	ruleCT            = "tls.cert.ct-missing"
	ruleNoRevocation  = "tls.cert.no-revocation-info"
	ruleMustStaple    = "tls.cert.must-staple"
	ruleNoStapling    = "tls.ocsp.no-stapling"
	ruleUsage         = "tls.cert.usage"
	rulePrecert       = "tls.cert.precertificate"
	ruleP256CA        = "tls.cert.p256-ca"
	expiringThreshold = 30 * 24 * time.Hour
)

// Certificate performs a TLS handshake with an HTTPS target and checks the
// certificate and chain: validity dates, host name, trust (completing a
// chain the server left incomplete from AIA URLs, as browsers do),
// distrusted CAs, keys (including ROCA, and CA keys using P-256, which Chrome
// will distrust), signatures, and, for publicly
// trusted certificates, CA/Browser Forum validity limits, Certificate
// Transparency, and revocation information. It records the connection and
// every certificate as observations.
type Certificate struct{}

func (Certificate) Meta() engine.Meta {
	return engine.Meta{
		ID:   "tls.certificate",
		Name: "TLS certificate",
		Description: "Checks the server's certificate and chain: dates, host name, trust and distrusted CAs, keys " +
			"(including ROCA and P-256 CA keys Chrome will distrust), signatures, CA/Browser Forum limits, Certificate Transparency, and Must-Staple.",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Passive,
		Tags:          []string{"tls", "certificate"},
		Rules: []string{ruleExpired, ruleNotYetValid, ruleExpiring, ruleMismatch, ruleNoSAN, ruleUntrusted, ruleDistrusted, rulePlatformTrust,
			ruleIncomplete, ruleChainIssues, ruleWeakKey, ruleROCA, ruleDebianWeak, ruleSigBroken, ruleSigWeak, ruleValidity, ruleCT,
			ruleNoRevocation, ruleMustStaple, ruleNoStapling, ruleUsage, rulePrecert, ruleP256CA},
		Observes: []string{"tls.connection", "tls.certificate", "tls.trust"},
	}
}

// target returns the TLS address and SNI name of an HTTPS target.
func target(env *engine.Env) (addr, serverName string, ok bool) {
	host, port := env.Target.Hostname(), env.Target.Port()
	switch {
	case env.Target.Scheme == "https":
		if port == "" {
			port = "443"
		}
	case env.Target.Scheme == "tls" || env.Settings.StartTLS != "":
		if port == "" {
			return "", "", false
		}
	default:
		return "", "", false
	}
	if net.ParseIP(host) == nil {
		serverName = host
	}
	return net.JoinHostPort(host, port), serverName, true
}

// upgrade returns the STARTTLS exchange that precedes TLS on each
// connection, or nil.
func upgrade(env *engine.Env) func(context.Context, net.Conn) (net.Conn, error) {
	proto := env.Settings.StartTLS
	if proto == "" {
		return nil
	}
	host := env.Target.Hostname()
	return func(ctx context.Context, c net.Conn) (net.Conn, error) {
		return starttls.UpgradeConn(ctx, c, proto, host)
	}
}

// handshake performs a TLS handshake with the target (after any STARTTLS
// exchange), directly rather than through --proxy.
func handshake(ctx context.Context, env *engine.Env, addr string, cfg *tls.Config) (*tls.ConnectionState, error) {
	return env.HTTP.TLSHandshakeWith(ctx, addr, cfg, upgrade(env))
}

// dialer returns a tlsprobe dialer for the target: a direct connection,
// then any STARTTLS exchange.
func dialer(env *engine.Env, addr string) tlsprobe.Dialer {
	up := upgrade(env)
	return func(ctx context.Context) (net.Conn, error) {
		c, err := env.HTTP.DialDirect(ctx, addr)
		if err != nil || up == nil {
			return c, err
		}
		u, err := up(ctx, c)
		if err != nil {
			_ = c.Close()
			return nil, err
		}
		return u, nil
	}
}

// targetConfig is clientConfig for the target: HTTP application protocols
// are offered only to HTTPS targets, since other servers may refuse a
// handshake offering protocols they do not speak (Exim answers
// no_application_protocol).
func targetConfig(env *engine.Env, serverName string) *tls.Config {
	cfg := clientConfig(serverName)
	if env.Target.Scheme != "https" {
		cfg.NextProtos = nil
	}
	return cfg
}

// clientConfig accepts any certificate (it is judged separately) and every
// protocol version and suite Go supports, to complete as many handshakes
// as possible.
func clientConfig(serverName string) *tls.Config {
	var suites []uint16
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		suites = append(suites, s.ID)
	}
	return &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true, //nolint:gosec // the certificate is what the check examines
		MinVersion:         tls.VersionTLS10,
		CipherSuites:       suites,
		NextProtos:         []string{"h2", "http/1.1"},
	}
}

// mozillaStore decides which certificates are publicly trusted (so public
// PKI rules apply); tests replace it.
var mozillaStore = truststore.Mozilla

func trustStore(env *engine.Env) (*truststore.Store, error) {
	if env.Settings.TrustStore != nil {
		return env.Settings.TrustStore, nil
	}
	return mozillaStore()
}

// siteURL is the location of findings about the TLS server at addr: an
// https:// URL, or for yawast tls the target's scheme (tls, or the STARTTLS
// protocol).
func siteURL(env *engine.Env, addr string) string {
	u := &url.URL{Scheme: env.Target.Scheme, Host: addr}
	if u.Scheme == "https" {
		u.Path = "/"
	}
	return u.String()
}

func (Certificate) Run(ctx context.Context, env *engine.Env) error {
	addr, serverName, ok := target(env)
	if !ok {
		return nil
	}
	if env.HTTP.Proxy() != nil {
		env.Note("TLS checks connect to " + addr + " directly, not through --proxy: an intercepting proxy would " +
			"terminate the TLS being tested")
	}
	store, err := trustStore(env)
	if err != nil {
		return err
	}
	mozilla, err := mozillaStore()
	if err != nil {
		return err
	}
	raw := false
	state, err := handshake(ctx, env, addr, targetConfig(env, serverName))
	if err != nil {
		// crypto/tls doesn't complete handshakes with the oldest servers
		// (SSL 3.0 only, DSA certificates, DHE or Camellia suites alone),
		// which are the ones most likely to have certificate problems: the
		// chain is read from the handshake itself.
		st, ok := rawState(ctx, env, addr, serverName, "")
		if !ok {
			note := fmt.Sprintf("no TLS handshake with %s (%v); certificate checks did not run", addr, err)
			if env.Settings.StartTLS == "" && env.Target.Scheme == "tls" {
				// Detection reads greetings; servers that wait for the client
				// are known only by their default ports.
				note += ". If the service upgrades to TLS in-band, give --starttls: RDP, LDAP, XMPP, PostgreSQL, and " +
					"MS-SQL can only be recognized on their usual ports"
			}
			env.Note(note)
			return nil
		}
		env.Note(fmt.Sprintf("Go's TLS couldn't complete a handshake with %s (%v); the certificate was read from the "+
			"server's handshake instead, so stapled OCSP responses and SCTs sent in TLS weren't checked", addr, err))
		state, raw = st, true
	}
	if len(state.PeerCertificates) == 0 {
		env.Note("the server sent no certificate; certificate checks did not run")
		return nil
	}
	if !raw {
		state = restaple(ctx, env, addr, serverName, state)
	}
	env.UseData(store.Source)

	r := &certRun{env: env, addr: addr, serverName: serverName, state: state, served: state.PeerCertificates,
		leaf: state.PeerCertificates[0], now: time.Now(), raw: raw}
	r.run(ctx, store, mozilla)
	engine.Set(env.KB, facts.TLS, facts.TLSInfo{Addr: addr, ServerName: serverName, State: state,
		Issuer: r.issuer(), Public: r.public})

	judged := map[string]bool{tlsx.Fingerprint(r.leaf): true}
	// A server with both an RSA and an ECDSA certificate serves each to
	// the clients that ask for it: the other one is judged too.
	other := "ECDSA"
	if r.leaf.PublicKeyAlgorithm == x509.ECDSA {
		other = "RSA"
	}
	if st, ok := rawState(ctx, env, addr, serverName, other); ok && !judged[tlsx.Fingerprint(st.PeerCertificates[0])] {
		judged[tlsx.Fingerprint(st.PeerCertificates[0])] = true
		alt := &certRun{env: env, addr: addr, serverName: serverName, state: st, served: st.PeerCertificates,
			leaf: st.PeerCertificates[0], now: r.now, raw: true, secondary: true,
			which: "the " + other + " certificate, served to clients that ask for " + other}
		alt.run(ctx, store, mozilla)
	}
	checkAddresses(ctx, env, addr, serverName, judged, store, mozilla, r.now)
	return nil
}

// rawState reads the certificate chain the server serves with suites of
// auth (any if ""), from the handshake itself (tlsprobe), as a connection
// state with no session details.
func rawState(ctx context.Context, env *engine.Env, addr, serverName, auth string) (*tls.ConnectionState, bool) {
	p, err := tlsprobe.New(dialer(env, addr), serverName)
	if err != nil {
		return nil, false
	}
	ders, v := p.Chain(ctx, auth)
	var certs []*x509.Certificate
	for _, der := range ders {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			break // the chain from here can't be judged
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, false
	}
	return &tls.ConnectionState{Version: v, PeerCertificates: certs}, true
}

// maxAddresses bounds the addresses whose certificates are checked.
const maxAddresses = 8

// checkAddresses checks the certificate at each of the host's other
// addresses (DNS round robin, IPv4 and IPv6): the TLS checks test one
// (httpx pins direct connections to it, so their results don't mix
// servers), and a server behind another address may serve another
// certificate.
func checkAddresses(ctx context.Context, env *engine.Env, addr, serverName string, judged map[string]bool,
	store, mozilla *truststore.Store, now time.Time) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || net.ParseIP(host) != nil {
		return
	}
	addrs, pinned := env.HTTP.Addresses(ctx, host)
	if len(addrs) < 2 {
		return
	}
	var checked, failed []string
	for _, a := range addrs {
		if a == pinned || len(checked)+len(failed) == maxAddresses {
			continue
		}
		at := net.JoinHostPort(a, port)
		st, err := handshake(ctx, env, at, targetConfig(env, serverName))
		if err != nil || len(st.PeerCertificates) == 0 {
			failed = append(failed, a)
			continue
		}
		checked = append(checked, a)
		if fp := tlsx.Fingerprint(st.PeerCertificates[0]); !judged[fp] {
			judged[fp] = true
			alt := &certRun{env: env, addr: addr, serverName: serverName, state: st, served: st.PeerCertificates,
				leaf: st.PeerCertificates[0], now: now, secondary: true, which: "the certificate served at " + a}
			alt.run(ctx, store, mozilla)
		}
	}
	msg := fmt.Sprintf("%s resolves to %d addresses; the TLS tests used %s", host, len(addrs), pinned)
	if len(checked) > 0 {
		msg += "; the certificates at " + strings.Join(checked, ", ") + " were checked too"
	}
	if len(failed) > 0 {
		msg += "; no TLS handshake at " + strings.Join(failed, ", ")
	}
	env.Note(msg)
}

// run judges the certificate and its chain.
func (r *certRun) run(ctx context.Context, store, mozilla *truststore.Store) {
	fetch := r.fetchIssuer(ctx)
	r.trust = tlsx.Verify(r.served, store, fetch)
	public := r.trust
	if store != mozilla {
		public = tlsx.Verify(r.served, mozilla, fetch)
	}
	r.public = public.Trusted() || public.Distrusted != nil
	r.publicChains = public.Chains
	r.platformTrust(public, mozilla, append(slices.Clone(r.trust.Fetched), public.Fetched...))

	r.dates()
	r.hostName()
	r.chainTrust(store)
	r.keysAndSignatures()
	r.chromeP256()
	r.leafPolicy()
	r.observe(ctx)
}

// stapleRetryDelay is how long to wait before asking again for a stapled
// OCSP response: servers such as nginx fetch one only after the first
// handshake that asks for it.
var stapleRetryDelay = 2 * time.Second

// restaple repeats the handshake once when the certificate names an OCSP
// responder but no response was stapled, returning the state that has one.
func restaple(ctx context.Context, env *engine.Env, addr, serverName string, state *tls.ConnectionState) *tls.ConnectionState {
	if len(state.OCSPResponse) > 0 || len(state.PeerCertificates[0].OCSPServer) == 0 {
		return state
	}
	select {
	case <-ctx.Done():
		return state
	case <-time.After(stapleRetryDelay):
	}
	again, err := handshake(ctx, env, addr, targetConfig(env, serverName))
	if err != nil || len(again.OCSPResponse) == 0 || len(again.PeerCertificates) == 0 ||
		!again.PeerCertificates[0].Equal(state.PeerCertificates[0]) {
		return state
	}
	return again
}

type certRun struct {
	env        *engine.Env
	addr       string
	serverName string
	state      *tls.ConnectionState
	served     []*x509.Certificate
	leaf       *x509.Certificate
	trust      tlsx.Trust
	public     bool
	// publicChains are the chains to Mozilla's store, which stands in for
	// the browsers' root stores.
	publicChains [][]*x509.Certificate
	now          time.Time
	// raw: the chain was read from the handshake (tlsprobe), without a
	// session: stapled OCSP and SCTs sent in TLS are unknown.
	raw bool
	// secondary: another certificate the server serves (the other key
	// type, or at another address), described by which; its findings are
	// keyed apart from the main certificate's.
	secondary bool
	which     string
}

// fetchIssuer returns a function that fetches a CA certificate from an AIA
// URL (http only, as the Baseline Requirements specify), in DER or PEM.
func (r *certRun) fetchIssuer(ctx context.Context) tlsx.FetchIssuer {
	return func(u string) (*x509.Certificate, error) {
		if !strings.HasPrefix(u, "http://") {
			return nil, fmt.Errorf("not an http URL: %s", u)
		}
		ex, err := r.env.HTTP.Get(ctx, u)
		if err != nil {
			return nil, err
		}
		if ex.Response.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("%s: status %d", u, ex.Response.StatusCode)
		}
		der := ex.Body
		if block, _ := pem.Decode(ex.Body); block != nil {
			der = block.Bytes
		}
		return x509.ParseCertificate(der)
	}
}

// issuer returns the leaf's issuer certificate, if known.
func (r *certRun) issuer() *x509.Certificate {
	if len(r.trust.Chains) > 0 && len(r.trust.Chains[0]) > 1 {
		return r.trust.Chains[0][1]
	}
	for _, c := range append(append([]*x509.Certificate{}, r.served[1:]...), r.trust.Fetched...) {
		if r.leaf.CheckSignatureFrom(c) == nil {
			return c
		}
	}
	return nil
}

func role(i int, c *x509.Certificate) string {
	switch {
	case i == 0:
		return "leaf"
	case tlsx.SelfSigned(c):
		return "root"
	}
	return "intermediate"
}

func label(i int, c *x509.Certificate) string {
	name := c.Subject.CommonName
	if name == "" {
		name = c.Subject.String()
	}
	return fmt.Sprintf("%s (%s)", name, role(i, c))
}

func (r *certRun) emit(rule, key, highlight string, conf finding.Confidence, data map[string]string) {
	if r.which != "" {
		key += " [" + r.which + "]"
		if data == nil {
			data = map[string]string{}
		}
		data["certificate"] = r.which
	}
	emit(r.env, finding.Finding{
		RuleID:     rule,
		Confidence: conf,
		Location:   finding.Location{URL: siteURL(r.env, r.addr)},
		Key:        key,
		Evidence:   finding.Evidence{Highlight: highlight, Data: data},
	})
}

func certData(c *x509.Certificate, extra map[string]string) map[string]string {
	d := map[string]string{"subject": c.Subject.String(), "fingerprint": tlsx.Fingerprint(c)}
	for k, v := range extra {
		d[k] = v
	}
	return d
}

func (r *certRun) dates() {
	for i, c := range r.served {
		if i > 0 && tlsx.SelfSigned(c) {
			continue // a served root's dates do not matter: clients use their own copy
		}
		switch {
		case r.now.After(c.NotAfter):
			r.emit(ruleExpired, label(i, c), "", finding.ConfidenceCertain,
				certData(c, map[string]string{"not_after": c.NotAfter.UTC().Format(time.RFC3339)}))
		case r.now.Before(c.NotBefore):
			r.emit(ruleNotYetValid, label(i, c), "", finding.ConfidenceCertain,
				certData(c, map[string]string{"not_before": c.NotBefore.UTC().Format(time.RFC3339)}))
		case i == 0 && c.NotAfter.Sub(r.now) < expiringThreshold:
			days := int(c.NotAfter.Sub(r.now).Hours() / 24)
			r.emit(ruleExpiring, label(i, c), "", finding.ConfidenceCertain,
				certData(c, map[string]string{"not_after": c.NotAfter.UTC().Format(time.RFC3339), "days": strconv.Itoa(days)}))
		}
	}
}

func (r *certRun) hostName() {
	host := r.env.Target.Hostname()
	if len(r.leaf.DNSNames) == 0 && len(r.leaf.IPAddresses) == 0 {
		r.emit(ruleNoSAN, label(0, r.leaf), r.leaf.Subject.CommonName, finding.ConfidenceCertain,
			certData(r.leaf, map[string]string{"host": host}))
		return
	}
	if err := r.leaf.VerifyHostname(host); err != nil {
		names := append([]string{}, r.leaf.DNSNames...)
		for _, ip := range r.leaf.IPAddresses {
			names = append(names, ip.String())
		}
		r.emit(ruleMismatch, label(0, r.leaf), "", finding.ConfidenceCertain,
			certData(r.leaf, map[string]string{"host": host, "sans": strings.Join(names, ", ")}))
	}
}

func (r *certRun) chainTrust(store *truststore.Store) {
	t := r.trust
	storeName := "Mozilla's root store"
	if store.System {
		storeName = "the system trust store"
	}
	switch {
	case t.Distrusted != nil:
		after := t.Distrusted.DistrustAfter
		if after == "" {
			after = "every certificate"
		}
		r.emit(ruleDistrusted, label(0, r.leaf), t.Distrusted.Name, finding.ConfidenceCertain, certData(r.leaf, map[string]string{
			"root": t.Distrusted.Name, "ca_owner": t.Distrusted.Owner, "distrusted_after": after,
			"issued": r.leaf.NotBefore.UTC().Format("2006-01-02"),
		}))
	case !t.Trusted():
		var unknown x509.UnknownAuthorityError
		reason := "no chain to a root in " + storeName
		switch {
		case tlsx.SelfSigned(r.leaf):
			reason = "self-signed certificate"
		case slices.ContainsFunc(r.served, tlsx.SymantecPKI):
			// Mozilla removed these roots, so no chain is found; say why.
			reason = "issued under Symantec's PKI (VeriSign, GeoTrust, thawte, RapidSSL), which browsers stopped trusting in 2018"
		case !errors.As(t.Err, &unknown):
			reason = "the certificate was rejected: " + fmt.Sprint(t.Err)
		}
		r.emit(ruleUntrusted, label(0, r.leaf), "", finding.ConfidenceCertain, certData(r.leaf, map[string]string{
			"reason": reason, "issuer": r.leaf.Issuer.String(), "error": fmt.Sprint(t.Err),
		}))
	case len(t.Fetched) > 0:
		var names []string
		for _, c := range t.Fetched {
			names = append(names, c.Subject.CommonName)
		}
		r.emit(ruleIncomplete, label(0, r.leaf), "", finding.ConfidenceCertain,
			certData(r.leaf, map[string]string{"missing": strings.Join(names, ", "), "served": strconv.Itoa(len(r.served))}))
	}
	if issues := tlsx.ChainIssues(r.served); len(issues) > 0 {
		r.emit(ruleChainIssues, label(0, r.leaf), "", finding.ConfidenceCertain,
			map[string]string{"issues": strings.Join(issues, "; ")})
	}
}

func (r *certRun) keysAndSignatures() {
	for i, c := range r.served {
		if i > 0 && tlsx.SelfSigned(c) {
			continue // roots are judged by root programs, not by this server
		}
		alg, bits, weak := tlsx.KeyInfo(c.PublicKey)
		if weak {
			r.emit(ruleWeakKey, label(i, c), fmt.Sprintf("%s %d", alg, bits), finding.ConfidenceCertain,
				certData(c, map[string]string{"key": fmt.Sprintf("%s %d", alg, bits)}))
		}
		if r.env.Settings.DebianWeakKeys.Has(c.PublicKey) {
			r.emit(ruleDebianWeak, label(i, c), "", finding.ConfidenceCertain, certData(c, map[string]string{"key": fmt.Sprintf("%s %d", alg, bits)}))
		}
		if tlsx.ROCA(c.PublicKey) {
			r.emit(ruleROCA, label(i, c), "", finding.ConfidenceFirm, certData(c, map[string]string{"key": fmt.Sprintf("%s %d", alg, bits)}))
		}
		switch tlsx.SignatureStrength(c) {
		case "broken":
			r.emit(ruleSigBroken, label(i, c), c.SignatureAlgorithm.String(), finding.ConfidenceCertain,
				certData(c, map[string]string{"signature": c.SignatureAlgorithm.String()}))
		case "weak":
			r.emit(ruleSigWeak, label(i, c), c.SignatureAlgorithm.String(), finding.ConfidenceCertain,
				certData(c, map[string]string{"signature": c.SignatureAlgorithm.String()}))
		}
	}
}

// chromeP256 reports a publicly trusted certificate whose every chain
// passes through a CA key using ECDSA P-256, which Chrome stops trusting on
// tlsx.ChromeP256Distrust. Browsers do not connect to STARTTLS services, so
// they are skipped.
func (r *certRun) chromeP256() {
	if r.env.Settings.StartTLS != "" || len(r.publicChains) == 0 {
		return
	}
	var hit []string
	for _, chain := range r.publicChains {
		var names []string
		for i, c := range chain {
			if i > 0 && tlsx.P256(c.PublicKey) {
				names = append(names, label(i, c))
			}
		}
		if len(names) == 0 {
			return // a chain Chrome will still trust
		}
		if hit == nil {
			hit = names
		}
	}
	r.emit(ruleP256CA, label(0, r.leaf), hit[0], finding.ConfidenceFirm, certData(r.leaf, map[string]string{
		"p256_ca_keys":    strings.Join(hit, "; "),
		"chrome_distrust": tlsx.ChromeP256Distrust.Format("2006-01-02"),
	}))
}

func (r *certRun) leafPolicy() {
	leaf := r.leaf
	if r.public {
		if limit := tlsx.MaxValidity(leaf.NotBefore); limit > 0 && tlsx.ValidityPeriod(leaf) > limit {
			r.emit(ruleValidity, label(0, leaf), "", finding.ConfidenceCertain, certData(leaf, map[string]string{
				"validity_days": strconv.Itoa(int(tlsx.ValidityPeriod(leaf).Hours() / 24)),
				"limit_days":    strconv.Itoa(int(limit.Hours() / 24)),
				"issued":        leaf.NotBefore.UTC().Format("2006-01-02"),
			}))
		}
		embedded, inTLS := tlsx.EmbeddedSCTs(leaf), len(r.state.SignedCertificateTimestamps)
		if !r.raw && !leaf.NotBefore.Before(tlsx.CTRequiredFrom) && embedded < tlsx.RequiredSCTs(leaf) && inTLS < 2 {
			r.emit(ruleCT, label(0, leaf), "", finding.ConfidenceFirm, certData(leaf, map[string]string{
				"embedded_scts": strconv.Itoa(embedded), "tls_scts": strconv.Itoa(inTLS),
				"required": strconv.Itoa(tlsx.RequiredSCTs(leaf)),
			}))
		}
		if len(leaf.CRLDistributionPoints) == 0 && len(leaf.OCSPServer) == 0 {
			r.emit(ruleNoRevocation, label(0, leaf), "", finding.ConfidenceCertain, certData(leaf, nil))
		}
	}
	switch {
	case r.raw: // whether a response is stapled is unknown
	case tlsx.MustStaple(leaf) && len(r.state.OCSPResponse) == 0:
		r.emit(ruleMustStaple, label(0, leaf), "", finding.ConfidenceCertain, certData(leaf, nil))
	case len(leaf.OCSPServer) > 0 && len(r.state.OCSPResponse) == 0:
		r.emit(ruleNoStapling, label(0, leaf), "", finding.ConfidenceFirm,
			certData(leaf, map[string]string{"ocsp_responder": leaf.OCSPServer[0]}))
	}
	if problems := tlsx.UsageProblems(leaf); len(problems) > 0 {
		r.emit(ruleUsage, label(0, leaf), "", finding.ConfidenceCertain,
			certData(leaf, map[string]string{"problems": strings.Join(problems, "; ")}))
	}
	if tlsx.Precertificate(leaf) {
		r.emit(rulePrecert, label(0, leaf), "", finding.ConfidenceCertain, certData(leaf, nil))
	}
}

func (r *certRun) observe(ctx context.Context) {
	if r.secondary {
		for i, c := range r.served {
			r.env.Observe(finding.Observation{Kind: "tls.certificate", Subject: tlsx.Fingerprint(c), Value: role(i, c),
				Data: withWhich(tlsx.Describe(c), r.which)})
		}
		return
	}
	data := map[string]string{
		"cipher":       tls.CipherSuiteName(r.state.CipherSuite),
		"ocsp_stapled": strconv.FormatBool(len(r.state.OCSPResponse) > 0),
		"tls_scts":     strconv.Itoa(len(r.state.SignedCertificateTimestamps)),
		"trusted":      strconv.FormatBool(r.trust.Trusted()),
	}
	if r.state.NegotiatedProtocol != "" {
		data["alpn"] = r.state.NegotiatedProtocol
	}
	if r.raw {
		data["source"] = "the server's handshake (Go's TLS couldn't complete one)"
		delete(data, "ocsp_stapled")
		delete(data, "tls_scts")
		delete(data, "cipher")
	}
	if r.serverName != "" && !r.raw {
		// The certificate served to clients that send no SNI.
		if st, err := handshake(ctx, r.env, r.addr, targetConfig(r.env, "")); err != nil {
			data["without_sni"] = "handshake failed"
		} else if len(st.PeerCertificates) > 0 {
			if c := st.PeerCertificates[0]; tlsx.Fingerprint(c) == tlsx.Fingerprint(r.leaf) {
				data["without_sni"] = "same certificate"
			} else {
				data["without_sni"] = "different certificate: " + c.Subject.String()
			}
		}
	}
	r.env.Observe(finding.Observation{Kind: "tls.connection", Subject: r.addr, Value: tls.VersionName(r.state.Version), Data: data})
	for i, c := range r.served {
		r.env.Observe(finding.Observation{Kind: "tls.certificate", Subject: tlsx.Fingerprint(c), Value: role(i, c), Data: tlsx.Describe(c)})
	}
	for _, c := range r.trust.Fetched {
		r.env.Observe(finding.Observation{Kind: "tls.certificate", Subject: tlsx.Fingerprint(c), Value: "fetched", Data: tlsx.Describe(c)})
	}
}

func withWhich(d map[string]string, which string) map[string]string {
	if which != "" {
		d["certificate"] = which
	}
	return d
}

// platformTrust checks the chain against Apple's, Google Chrome's, and
// Microsoft's root stores too (embedded from the CCADB): the result is an
// observation, and a chain one program trusts and another doesn't is a
// finding (its users see an error where others don't). Chrome's and
// Apple's own constraints beyond their stores (a CA distrusted for
// certificates issued after a date) aren't modelled.
func (r *certRun) platformTrust(mozilla tlsx.Trust, mozStore *truststore.Store, fetched []*x509.Certificate) {
	plats, err := truststore.Platforms()
	if err != nil || len(r.served) == 0 {
		return
	}
	leaf := r.served[0]
	at := time.Now()
	if at.Before(leaf.NotBefore) || at.After(leaf.NotAfter) {
		at = leaf.NotBefore.Add(time.Second) // judged as if in date: dates are reported apart
	}
	inter := x509.NewCertPool()
	for _, c := range append(slices.Clone(r.served[1:]), fetched...) {
		inter.AddCert(c)
	}
	data := map[string]string{}
	var yes, no []string
	verdict := func(name string, ok bool, note string) {
		v := "not trusted"
		if ok {
			v = "trusted" + note
			yes = append(yes, name)
		} else {
			no = append(no, name)
		}
		data[name] = v
	}
	// Mozilla's verdict is the embedded store's: a store given instead (a
	// test's, or a private PKI's) isn't Mozilla's root program.
	mozOK := mozilla.Trusted()
	if real, err := truststore.Mozilla(); err == nil && mozStore != real {
		_, err := leaf.Verify(x509.VerifyOptions{Roots: real.Pool, Intermediates: inter, CurrentTime: at,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
		mozOK = err == nil
	}
	verdict("mozilla", mozOK, "")
	for _, n := range truststore.PlatformNames {
		p := plats[n]
		chains, err := leaf.Verify(x509.VerifyOptions{Roots: p.Pool, Intermediates: inter, CurrentTime: at,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
		note := ""
		if err == nil && len(chains) > 0 && p.Restricted[truststore.Fingerprint(chains[0][len(chains[0])-1])] {
			note = " (the root takes no new certificates)"
		}
		verdict(n, err == nil, note)
	}
	value := strings.Join(yes, ", ")
	if value == "" {
		value = "none"
	}
	r.env.Observe(finding.Observation{Kind: "tls.trust", Subject: tlsx.Fingerprint(leaf), Value: value, Data: data})
	if len(yes) > 0 && len(no) > 0 {
		r.emit(rulePlatformTrust, label(0, leaf), "", finding.ConfidenceFirm, certData(leaf, map[string]string{
			"trusted_by": strings.Join(yes, ", "), "not_trusted_by": strings.Join(no, ", "),
			"how": "the chain leads to a root some root programs include and others don't, so some clients reject it",
		}))
	}
}
