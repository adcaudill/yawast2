package tlscheck

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/starttls"
	"github.com/adcaudill/yawast2/internal/tlsprobe"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Config{}) }

// Rule IDs.
const (
	ruleSSLv2         = "tls.protocol.sslv2"
	ruleSSLv3         = "tls.protocol.sslv3"
	ruleDROWN         = "tls.drown"
	rulePOODLE        = "tls.poodle"
	ruleDeprecated    = "tls.protocol.deprecated"
	ruleNoModern      = "tls.protocol.no-modern"
	ruleNoTLS13       = "tls.protocol.no-tls13"
	ruleNoSentinel    = "tls.protocol.no-downgrade-sentinel"
	ruleIntolerance   = "tls.protocol.intolerance"
	ruleNullAnon      = "tls.cipher.null-anon"
	ruleIntegrityOnly = "tls.cipher.integrity-only"
	ruleExport        = "tls.cipher.export"
	ruleDESRC2IDEA    = "tls.cipher.des-rc2-idea"
	ruleRC4           = "tls.cipher.rc4"
	ruleRC4Fallback   = "tls.cipher.rc4.fallback"
	rule3DES          = "tls.cipher.3des"
	rule3DESFallback  = "tls.cipher.3des.fallback"
	ruleNoFS          = "tls.cipher.no-forward-secrecy"
	ruleNoFSFallback  = "tls.cipher.no-forward-secrecy.fallback"
	ruleNonFIPS       = "tls.cipher.non-fips"
	ruleCBC           = "tls.cipher.cbc"
	ruleNoAEAD        = "tls.cipher.no-aead"
	ruleCCM8          = "tls.cipher.ccm8"
	ruleClientOrder   = "tls.cipher.client-order"
	ruleDHBroken      = "tls.dh.broken"
	ruleDHWeak        = "tls.dh.weak"
	ruleDHKnown       = "tls.dh.known-prime"
	ruleDHReuse       = "tls.dh.key-reuse"
	ruleECDHReuse     = "tls.ecdh.key-reuse"
	ruleWeakGroup     = "tls.ecdh.weak-group"
	ruleNoPQ          = "tls.kx.no-post-quantum"
	ruleMD5SigAlg     = "tls.sigalg.md5"
	ruleSHA1SigAlg    = "tls.sigalg.sha1"
)

// Config enumerates the server's TLS configuration with its own
// ClientHellos (internal/tlsprobe): protocol versions from SSL 2.0 to TLS
// 1.3, cipher suites per version and the server's order, named groups
// (including post-quantum hybrids), Diffie-Hellman parameters and key reuse,
// weak handshake signatures, the TLS 1.3 downgrade sentinel, and ClientHello
// intolerance. It records the configuration, and which of Mozilla's
// configuration profiles it meets, as observations. It sends roughly 50 to
// 150 handshakes, directly (not through --proxy).
type Config struct{}

func (Config) Meta() engine.Meta {
	return engine.Meta{
		ID:   "tls.config",
		Name: "TLS protocols, cipher suites, and key exchange",
		Description: "Enumerates protocol versions, cipher suites, groups, and key exchange parameters with raw " +
			"ClientHellos, and compares the configuration with Mozilla's profiles.",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Safe,
		Tags:          []string{"tls"},
		Rules: []string{ruleSSLv2, ruleDROWN, ruleSSLv3, rulePOODLE, ruleDeprecated, ruleNoModern, ruleNoTLS13, ruleNoSentinel, ruleIntolerance,
			ruleNullAnon, ruleIntegrityOnly, ruleExport, ruleDESRC2IDEA, ruleRC4, ruleRC4Fallback, rule3DES, rule3DESFallback, ruleNoFS, ruleNoFSFallback, ruleNonFIPS, ruleCBC, ruleNoAEAD,
			ruleCCM8, ruleClientOrder, ruleDHBroken, ruleDHWeak, ruleDHKnown, ruleDHReuse, ruleECDHReuse, ruleWeakGroup,
			ruleNoPQ, ruleMD5SigAlg, ruleSHA1SigAlg},
		Observes: []string{"tls.protocol", "tls.groups", "tls.dh", "tls.profile"},
	}
}

type configRun struct {
	env  *engine.Env
	addr string
	res  *tlsprobe.Result
	reg  *tlsprobe.Registry
}

func (Config) Run(ctx context.Context, env *engine.Env) error {
	addr, serverName, ok := target(env)
	if !ok {
		return nil
	}
	p, err := tlsprobe.New(dialer(env, addr), serverName)
	if err != nil {
		return err
	}
	res, err := p.Scan(ctx)
	if err != nil {
		return err
	}
	for _, u := range res.Unknown {
		env.Note("TLS enumeration incomplete: " + u)
	}
	if errors.Is(p.DialErr, starttls.ErrRateLimited) {
		env.Note(rateLimitNote("the TLS enumeration", p.DialErr))
	}
	env.Log.Debug("TLS enumeration", "handshakes", p.Handshakes, "versions", len(res.Versions))
	if len(res.Versions) == 0 && !res.SSLv2 {
		env.Note("no SSL or TLS version was negotiated with " + addr + "; TLS configuration checks did not run")
		return nil
	}
	engine.Set(env.KB, facts.TLSScan, res)
	reg, _ := tlsprobe.Default()
	r := &configRun{env: env, addr: addr, res: res, reg: reg}
	r.protocols()
	r.ciphers()
	r.keyExchange()
	r.observe()
	return nil
}

func (r *configRun) emit(rule, key, highlight string, data map[string]string) {
	emit(r.env, finding.Finding{
		RuleID:     rule,
		Confidence: finding.ConfidenceCertain,
		Location:   finding.Location{URL: siteURL(r.env, r.addr)},
		Key:        key,
		Evidence:   finding.Evidence{Highlight: highlight, Data: data},
	})
}

func (r *configRun) protocols() {
	res := r.res
	if res.SSLv2 {
		r.emit(ruleSSLv2, "", "SSL 2.0", map[string]string{"ciphers": strings.Join(res.SSLv2Ciphers, ", ")})
	}
	if res.SSLv2 {
		r.emit(ruleDROWN, "", "SSL 2.0", map[string]string{"ciphers": strings.Join(res.SSLv2Ciphers, ", ")})
	}
	if res.Supports(tlsprobe.SSL30) {
		r.emit(ruleSSLv3, "", "SSL 3.0", nil)
		if cbc := r.suitesWhere(func(s tlsprobe.Suite, v uint16) bool { return v == tlsprobe.SSL30 && s.CBC }); len(cbc) > 0 {
			r.emit(rulePOODLE, "", "SSL 3.0", map[string]string{"suites": strings.Join(cbc, "; ")})
		}
	}
	for _, v := range []uint16{tlsprobe.TLS10, tlsprobe.TLS11} {
		if res.Supports(v) {
			var data map[string]string
			if v == tlsprobe.TLS10 && len(r.suitesWhere(func(s tlsprobe.Suite, sv uint16) bool { return sv == tlsprobe.TLS10 && s.CBC })) > 0 {
				data = map[string]string{"attack": "BEAST (CVE-2011-3389): CBC suites in TLS 1.0"}
			}
			r.emit(ruleDeprecated, tlsprobe.VersionName(v), tlsprobe.VersionName(v), data)
		}
	}
	switch {
	case !res.Supports(tlsprobe.TLS12) && !res.Supports(tlsprobe.TLS13):
		r.emit(ruleNoModern, "", "", map[string]string{"versions": r.versionList()})
	case !res.Supports(tlsprobe.TLS13):
		r.emit(ruleNoTLS13, "", "", map[string]string{"versions": r.versionList()})
	}
	if res.Sentinel != nil && !*res.Sentinel {
		r.emit(ruleNoSentinel, "", "", nil)
	}
	if len(res.Intolerance) > 0 {
		r.emit(ruleIntolerance, "", "", map[string]string{"fails_on": strings.Join(res.Intolerance, "; ")})
	}
}

func (r *configRun) versionList() string {
	var out []string
	if r.res.SSLv2 {
		out = append(out, "SSL 2.0")
	}
	for _, v := range r.res.Versions {
		out = append(out, tlsprobe.VersionName(v))
	}
	return strings.Join(out, ", ")
}

// suitesWhere lists the supported suites matching f, each with its versions.
func (r *configRun) suitesWhere(f func(tlsprobe.Suite, uint16) bool) []string {
	versions := map[uint16][]string{}
	var order []uint16
	for _, v := range r.res.Versions {
		for _, id := range r.res.Suites[v] {
			s, ok := r.reg.Suite(id)
			if !ok || !f(s, v) {
				continue
			}
			if _, seen := versions[id]; !seen {
				order = append(order, id)
			}
			versions[id] = append(versions[id], tlsprobe.VersionName(v))
		}
	}
	out := make([]string, len(order))
	for i, id := range order {
		out[i] = fmt.Sprintf("%s (%s)", r.reg.SuiteName(id), strings.Join(versions[id], ", "))
	}
	return out
}

func (r *configRun) ciphers() {
	categories := []struct {
		rule string
		f    func(tlsprobe.Suite, uint16) bool
	}{
		{ruleNullAnon, func(s tlsprobe.Suite, _ uint16) bool { return !s.TLS13 && (s.NullCipher || s.Anonymous) }},
		{ruleIntegrityOnly, func(s tlsprobe.Suite, _ uint16) bool { return s.TLS13 && s.NullCipher }},
		{ruleExport, func(s tlsprobe.Suite, _ uint16) bool { return s.Export }},
		{ruleDESRC2IDEA, func(s tlsprobe.Suite, _ uint16) bool { return s.DES || s.RC2 || s.IDEA }},
		{ruleRC4, func(s tlsprobe.Suite, _ uint16) bool { return s.RC4 }},
		{rule3DES, func(s tlsprobe.Suite, _ uint16) bool { return s.TripleDES }},
		{ruleNoFS, func(s tlsprobe.Suite, _ uint16) bool { return !s.ForwardSecret() && !s.NullCipher && !s.Anonymous }},
		{ruleCBC, func(s tlsprobe.Suite, v uint16) bool { return v == tlsprobe.TLS12 && s.CBC }},
		{ruleCCM8, func(s tlsprobe.Suite, _ uint16) bool { return s.CCM8 }},
	}
	for _, c := range categories {
		if suites := r.suitesWhere(c.f); len(suites) > 0 {
			data := map[string]string{"suites": strings.Join(suites, "; "), "count": strconv.Itoa(len(suites))}
			if a := r.attacks(c.rule); a != "" {
				data["attack"] = a
			}
			rule := c.rule
			if fallback := fallbackRules[c.rule]; fallback != "" {
				if by, known := r.negotiatedBy(c.f); known {
					if len(by) == 0 {
						rule = fallback
						data["negotiated_by"] = "none of the simulated clients"
					} else {
						data["negotiated_by"] = strings.Join(by, ", ")
					}
				}
			}
			r.emit(rule, "", "", data)
		}
	}
	if r.env.Settings.Compliance == "nist-800-53" {
		r.nonFIPS()
	}
	if r.res.Supports(tlsprobe.TLS12) && len(r.suitesWhere(func(s tlsprobe.Suite, v uint16) bool { return v == tlsprobe.TLS12 && s.AEAD })) == 0 {
		r.emit(ruleNoAEAD, "", "", nil)
	}
	// Client order only matters when it lets a client get a weaker suite
	// while offering a strong one. Among equally strong suites it is fine,
	// and Mozilla's guidelines recommend it (clients without AES hardware
	// choose ChaCha20).
	if r.res.WeakChosen {
		weak := r.suitesWhere(func(s tlsprobe.Suite, v uint16) bool { return v == tlsprobe.TLS12 && (!s.AEAD || !s.ForwardSecret()) })
		r.emit(ruleClientOrder, "", "", map[string]string{"weaker_suites": strings.Join(weak, "; ")})
	}
}

// nonFIPSReason says why a suite isn't approved for federal systems (NIST
// SP 800-52 Rev. 2 and SP 800-131A Rev. 2), or "": only AES (GCM, CCM, or
// CBC) is an approved cipher in TLS, HMAC with SHA-1 or SHA-2, and RSA key
// transport (PKCS #1 v1.5) is disallowed after 2023.
func nonFIPSReason(s tlsprobe.Suite) string {
	switch {
	case s.NullCipher || s.Export || s.Anonymous:
		return "no encryption, export-grade, or unauthenticated"
	case !strings.HasPrefix(s.Cipher, "AES_"):
		return s.Cipher + " isn't an approved cipher"
	case strings.HasSuffix(s.Name, "_MD5"):
		return "an MD5 MAC"
	case s.KeyExchange == "RSA":
		return "RSA key transport, disallowed after 2023"
	}
	return ""
}

// nonFIPS reports suites that aren't FIPS-approved, for --compliance
// nist-800-53 only: what matters to systems that must use approved
// cryptography (SC-13) isn't a weakness for everyone (ChaCha20-Poly1305 is
// strong, and not approved).
func (r *configRun) nonFIPS() {
	byReason := map[string][]string{}
	var suites []string
	for _, v := range r.res.Versions {
		for _, id := range r.res.Suites[v] {
			s, ok := r.reg.Suite(id)
			if !ok {
				continue
			}
			if why := nonFIPSReason(s); why != "" {
				name := r.reg.SuiteName(id)
				if !slices.Contains(suites, name) {
					suites = append(suites, name)
					byReason[why] = append(byReason[why], name)
				}
			}
		}
	}
	if len(suites) == 0 {
		return
	}
	data := map[string]string{"suites": strings.Join(suites, "; "), "count": strconv.Itoa(len(suites)),
		"standard": "NIST SP 800-52 Rev. 2, SP 800-131A Rev. 2"}
	for why, names := range byReason {
		data["why: "+why] = strings.Join(names, "; ")
	}
	r.emit(ruleNonFIPS, "", "", data)
}

// fallbackRules are the weak suites whose harm needs the victim's own
// client to choose them (the handshake's Finished messages keep an
// attacker from forcing a suite): when no simulated client would, the
// lower-severity rule is reported instead. Without forward secrecy, only
// the connections that used such a suite can be decrypted with the
// server's key later.
var fallbackRules = map[string]string{rule3DES: rule3DESFallback, ruleRC4: ruleRC4Fallback, ruleNoFS: ruleNoFSFallback}

// negotiatedBy names the simulated clients (internal/tlsprobe's captured
// profiles) that would negotiate a suite matching f; known is false when
// the enumeration was partial, so the server's choices aren't known.
func (r *configRun) negotiatedBy(f func(tlsprobe.Suite, uint16) bool) (by []string, known bool) {
	clients, err := tlsprobe.Clients()
	if err != nil || len(clients) == 0 || r.res.Partial {
		return nil, false
	}
	for _, c := range clients {
		n := tlsprobe.Simulate(r.res, r.reg, c)
		if !n.OK {
			continue
		}
		if s, ok := r.reg.Suite(n.Suite); ok && f(s, n.Version) {
			by = append(by, c.Name)
		}
	}
	return by, true
}

// attacks names the published attacks a weakness enables, for the
// finding's data (SSL Labs and testssl.sh report them by these names).
func (r *configRun) attacks(rule string) string {
	switch rule {
	case rule3DES, rule3DESFallback:
		return "SWEET32 (CVE-2016-2183)"
	case ruleRC4:
		return "Bar Mitzvah and NOMORE (CVE-2013-2566, CVE-2015-2808)"
	case ruleCBC:
		return "LUCKY13 (CVE-2013-0169)"
	case ruleExport:
		var out []string
		if len(r.suitesWhere(func(s tlsprobe.Suite, _ uint16) bool { return s.Export && s.KeyExchange == "RSA" })) > 0 {
			out = append(out, "FREAK (CVE-2015-0204)")
		}
		if len(r.suitesWhere(func(s tlsprobe.Suite, _ uint16) bool { return s.Export && s.DHE() })) > 0 {
			out = append(out, "Logjam (CVE-2015-4000)")
		}
		return strings.Join(out, ", ")
	case ruleDHBroken, ruleDHWeak:
		return "Logjam (CVE-2015-4000)"
	}
	return ""
}

func (r *configRun) keyExchange() {
	res := r.res
	if dh := res.DH; dh != nil {
		data := map[string]string{"bits": strconv.Itoa(dh.Bits)}
		if dh.Known != nil {
			data["group"] = dh.Known.Name
		}
		with := func(attack string) map[string]string {
			d := maps.Clone(data)
			d["attack"] = attack
			return d
		}
		switch {
		case dh.Bits < 1024:
			r.emit(ruleDHBroken, "", strconv.Itoa(dh.Bits)+" bits", with(r.attacks(ruleDHBroken)))
		case dh.Bits < 2048:
			r.emit(ruleDHWeak, "", strconv.Itoa(dh.Bits)+" bits", with(r.attacks(ruleDHWeak)))
		}
		if dh.Known != nil && dh.Bits < 2048 {
			r.emit(ruleDHKnown, "", dh.Known.Name, with(r.attacks(ruleDHWeak)))
		}
		if dh.Reused {
			r.emit(ruleDHReuse, "", "", with("Raccoon (CVE-2020-1968)"))
		}
	}
	if res.ECDHReuse != nil && *res.ECDHReuse {
		r.emit(ruleECDHReuse, "", "", nil)
	}
	var weak []string
	for _, g := range append(append([]uint16{}, res.Groups12...), res.Groups13...) {
		if r.reg.Group(g).Weak() && !slices.Contains(weak, r.reg.Group(g).Name) {
			weak = append(weak, r.reg.Group(g).Name)
		}
	}
	if res.ExplicitCurves {
		weak = append(weak, "explicit curve parameters")
	}
	if len(weak) > 0 {
		r.emit(ruleWeakGroup, "", "", map[string]string{"groups": strings.Join(weak, ", ")})
	}
	pq := slices.ContainsFunc(res.Groups13, func(g uint16) bool { return r.reg.Group(g).PostQuantum() })
	if !pq && (res.Supports(tlsprobe.TLS12) || res.Supports(tlsprobe.TLS13)) {
		var data map[string]string
		if len(res.Groups13) > 0 {
			data = map[string]string{"tls13_groups": r.groupNames(res.Groups13)}
		}
		r.emit(ruleNoPQ, "", "", data)
	}
	if res.MD5SigAlg != 0 {
		r.emit(ruleMD5SigAlg, "", r.reg.SigSchemeName(res.MD5SigAlg), map[string]string{"signature_algorithm": r.reg.SigSchemeName(res.MD5SigAlg)})
	}
	if res.SHA1SigAlg != 0 {
		r.emit(ruleSHA1SigAlg, "", r.reg.SigSchemeName(res.SHA1SigAlg), map[string]string{"signature_algorithm": r.reg.SigSchemeName(res.SHA1SigAlg)})
	}
}

func (r *configRun) groupNames(ids []uint16) string {
	var out []string
	for _, g := range ids {
		out = append(out, r.reg.Group(g).Name)
	}
	return strings.Join(out, ", ")
}

func (r *configRun) observe() {
	res := r.res
	if res.SSLv2 {
		r.env.Observe(finding.Observation{Kind: "tls.protocol", Subject: r.addr, Value: "SSL 2.0", Items: res.SSLv2Ciphers})
	}
	for _, v := range res.Versions {
		var names []string
		for _, s := range res.Suites[v] {
			names = append(names, r.reg.SuiteName(s))
		}
		r.env.Observe(finding.Observation{Kind: "tls.protocol", Subject: r.addr, Value: tlsprobe.VersionName(v), Items: names,
			Data: map[string]string{"server_order": strconv.FormatBool(res.ServerOrder[v])}})
	}
	if len(res.Groups13) > 0 {
		r.env.Observe(finding.Observation{Kind: "tls.groups", Subject: r.addr, Value: "TLS 1.3", Items: strings.Split(r.groupNames(res.Groups13), ", ")})
	}
	if len(res.Groups12) > 0 {
		r.env.Observe(finding.Observation{Kind: "tls.groups", Subject: r.addr, Value: "TLS 1.2 and earlier", Items: strings.Split(r.groupNames(res.Groups12), ", ")})
	}
	if dh := res.DH; dh != nil {
		data := map[string]string{"reused": strconv.FormatBool(dh.Reused)}
		if dh.Known != nil {
			data["group"] = dh.Known.Name
		}
		r.env.Observe(finding.Observation{Kind: "tls.dh", Subject: r.addr, Value: strconv.Itoa(dh.Bits), Data: data})
	}
	profile, data := r.profile()
	r.env.Observe(finding.Observation{Kind: "tls.profile", Subject: r.addr, Value: profile, Data: data})
}

// profile returns the strictest of Mozilla's profiles the configuration
// meets ("none" if neither), with why it misses the stricter ones.
func (r *configRun) profile() (string, map[string]string) {
	profiles, version, err := tlsprobe.MozillaProfiles()
	data := map[string]string{"guidelines": "Mozilla server-side TLS " + version}
	if err != nil {
		return "unknown", data
	}
	res := r.res
	for _, p := range profiles {
		var misses []string
		if res.SSLv2 {
			misses = append(misses, "SSL 2.0 enabled")
		}
		for _, v := range res.Versions {
			if !p.Versions[v] {
				misses = append(misses, tlsprobe.VersionName(v)+" enabled")
			}
		}
		for _, v := range res.Versions {
			allowed := p.Suites
			if v == tlsprobe.TLS13 {
				allowed = p.Suites13
			}
			for _, id := range res.Suites[v] {
				if name := r.reg.SuiteName(id); !allowed[name] && !slices.Contains(misses, name+" enabled") {
					misses = append(misses, name+" enabled")
				}
			}
		}
		for _, g := range append(append([]uint16{}, res.Groups13...), res.Groups12...) {
			if name := r.reg.Group(g).Name; !p.Groups[name] && !slices.Contains(misses, "group "+name+" enabled") {
				misses = append(misses, "group "+name+" enabled")
			}
		}
		if res.DH != nil && p.DHBits > 0 && res.DH.Bits < p.DHBits {
			misses = append(misses, fmt.Sprintf("DH group of %d bits (minimum %d)", res.DH.Bits, p.DHBits))
		}
		if len(misses) == 0 {
			return p.Name, data
		}
		const maxListed = 8
		if len(misses) > maxListed {
			misses = append(misses[:maxListed], fmt.Sprintf("and %d more", len(misses)-maxListed))
		}
		data["not_"+p.Name] = strings.Join(misses, "; ")
	}
	return "none", data
}
