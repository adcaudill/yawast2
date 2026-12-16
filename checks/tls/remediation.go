package tlscheck

import (
	"context"
	"crypto/ecdsa"
	"fmt"
	"slices"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/internal/tlsprobe"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Remediation{}) }

// Remediation turns the TLS findings into a change to make: the smallest
// hardened configuration, built from what the server has in steps, each
// simulated against the captured clients (tlsprobe.Remediate) to say what
// it fixes, who loses access, and who gets a better connection; with the
// configuration for the server software that terminates TLS, when it's
// known. It sends nothing.
type Remediation struct{}

func (Remediation) Meta() engine.Meta {
	return engine.Meta{
		ID:   "tls.remediation",
		Name: "TLS remediation plan",
		Description: "Proposes the smallest hardened TLS configuration, step by step, with what each step fixes and " +
			"which real clients it would lock out, simulated from the enumeration, and the configuration for the " +
			"server software (an observation).",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Passive,
		Tags:          []string{"tls"},
		Observes:      []string{"tls.remediation"},
	}
}

// stepRules are the rules each step addresses.
var stepRules = map[string][]string{
	"protocols-legacy":     {ruleSSLv2, ruleDROWN, ruleSSLv3, rulePOODLE},
	"protocols-deprecated": {ruleDeprecated, ruleNoModern},
	"suites": {ruleNullAnon, ruleExport, ruleDESRC2IDEA, ruleRC4, ruleRC4Fallback, rule3DES, rule3DESFallback,
		ruleNoFS, ruleNoFSFallback, ruleCBC, ruleNoAEAD, ruleCCM8, ruleClientOrder},
	"groups": {ruleWeakGroup},
	"tls13":  {ruleNoTLS13},
}

func (Remediation) Run(_ context.Context, env *engine.Env) error {
	res, ok := engine.Get(env.KB, facts.TLSScan)
	if !ok || res == nil || res.Partial || len(res.Versions) == 0 {
		return nil // no full enumeration to build on
	}
	reg, err := tlsprobe.Default()
	if err != nil {
		return nil
	}
	clients, err := tlsprobe.Clients()
	if err != nil || len(clients) == 0 {
		return nil
	}
	ecdsaKey := false
	if info, ok := engine.Get(env.KB, facts.TLS); ok && info.State != nil && len(info.State.PeerCertificates) > 0 {
		_, ecdsaKey = info.State.PeerCertificates[0].PublicKey.(*ecdsa.PublicKey)
	}
	reported := map[string]bool{}
	for _, r := range engine.Slice(env.KB, facts.TLSRules) {
		reported[r] = true
	}
	plan := tlsprobe.Remediate(res, reg, clients, ecdsaKey)
	dh := dhAdvice(reported, plan.Final, reg)
	sigalgs := reported[ruleSHA1SigAlg] || reported[ruleMD5SigAlg]
	if len(plan.Steps) == 0 && dh == "" && !sigalgs {
		return nil // nothing to change
	}

	data := map[string]string{"clients_simulated": fmt.Sprint(len(clients))}
	var items []string
	lostAny := false
	for i, s := range plan.Steps {
		line := fmt.Sprintf("%d. %s", i+1, s.Change)
		var fixes []string
		for _, r := range stepRules[s.ID] {
			if reported[r] {
				fixes = append(fixes, r)
			}
		}
		if len(fixes) > 0 {
			line += " (fixes " + strings.Join(fixes, ", ") + ")"
		}
		switch {
		case len(s.Lost) > 0:
			lostAny = true
			line += "; clients that would lose access: " + strings.Join(s.Lost, ", ")
		default:
			line += "; no simulated client loses access"
		}
		if len(s.Improved) > 0 {
			line += fmt.Sprintf("; %d get a better connection", len(s.Improved))
		}
		if s.Added {
			line += " (the server software must support it)"
		}
		items = append(items, line)
		data["step_"+s.ID] = line
	}
	if dh != "" {
		items = append(items, fmt.Sprintf("%d. %s", len(items)+1, dh))
	}
	if sigalgs {
		// Every captured client offers SHA-256 or better signatures.
		items = append(items, fmt.Sprintf("%d. Sign handshakes only with SHA-256 or better (fixes the tls.sigalg findings); "+
			"no simulated client loses access", len(items)+1))
	}
	terminator, cfg := serverConfig(env, plan.Final, reg, sigalgs)
	if cfg != "" {
		data["configuration"] = cfg
		data["server"] = terminator
	}
	if ciphers := opensslCiphers(plan.Final.Suites[tlsprobe.TLS12]); ciphers != "" {
		data["openssl_ciphers"] = ciphers
	}
	value := fmt.Sprintf("%d changes; no simulated client loses access", len(items))
	if lostAny {
		value = fmt.Sprintf("%d changes; some clients would lose access (see the steps)", len(items))
	}
	addr := ""
	if info, ok := engine.Get(env.KB, facts.TLS); ok {
		addr = info.Addr
	}
	env.Observe(finding.Observation{Kind: "tls.remediation", Subject: addr, Value: value, Items: items, Data: data})
	return nil
}

// dhAdvice is the step for a weak or shared Diffie-Hellman group, which the
// simulation can't weigh (clients don't say what group sizes they take),
// when the hardened configuration keeps DHE suites.
func dhAdvice(reported map[string]bool, final *tlsprobe.Result, reg *tlsprobe.Registry) string {
	if !reported[ruleDHBroken] && !reported[ruleDHWeak] && !reported[ruleDHKnown] && !reported[ruleDHReuse] {
		return ""
	}
	keeps := slices.ContainsFunc(final.Suites[tlsprobe.TLS12], func(id uint16) bool {
		s, ok := reg.Suite(id)
		return ok && s.DHE()
	})
	if !keeps {
		return "" // the suites step drops DHE
	}
	return "Use a 2048-bit (or larger) Diffie-Hellman group, such as RFC 7919's ffdhe2048, with a fresh key per handshake " +
		"(fixes the tls.dh findings), or drop the DHE suites"
}

// opensslNames are OpenSSL's names for the TLS 1.2 suites a hardened
// configuration keeps (forward-secret AEAD).
var opensslNames = map[uint16]string{
	0xC02B: "ECDHE-ECDSA-AES128-GCM-SHA256", 0xC02C: "ECDHE-ECDSA-AES256-GCM-SHA384", 0xCCA9: "ECDHE-ECDSA-CHACHA20-POLY1305",
	0xC02F: "ECDHE-RSA-AES128-GCM-SHA256", 0xC030: "ECDHE-RSA-AES256-GCM-SHA384", 0xCCA8: "ECDHE-RSA-CHACHA20-POLY1305",
	0x009E: "DHE-RSA-AES128-GCM-SHA256", 0x009F: "DHE-RSA-AES256-GCM-SHA384", 0xCCAA: "DHE-RSA-CHACHA20-POLY1305",
	0xC0AC: "ECDHE-ECDSA-AES128-CCM", 0xC0AD: "ECDHE-ECDSA-AES256-CCM", 0xC09E: "DHE-RSA-AES128-CCM", 0xC09F: "DHE-RSA-AES256-CCM",
	0xC05C: "ECDHE-ECDSA-ARIA128-GCM-SHA256", 0xC05D: "ECDHE-ECDSA-ARIA256-GCM-SHA384",
	0xC060: "ECDHE-ARIA128-GCM-SHA256", 0xC061: "ECDHE-ARIA256-GCM-SHA384",
}

// opensslCiphers is an OpenSSL cipher string for suites, or "" when one
// has no OpenSSL name here.
func opensslCiphers(suites []uint16) string {
	var names []string
	for _, id := range suites {
		n, ok := opensslNames[id]
		if !ok {
			return ""
		}
		names = append(names, n)
	}
	return strings.Join(names, ":")
}

// serverConfig returns the software that terminates TLS (the front tier
// behind a proxy) and its configuration for final, when it's one yawast
// knows how to configure.
func serverConfig(env *engine.Env, final *tlsprobe.Result, reg *tlsprobe.Registry, sigalgs bool) (string, string) {
	p := stack.Of(env)
	server := ""
	if proxied, front, _ := p.Proxied(); proxied {
		server = front
	} else {
		for _, v := range p.Values(stack.Server) {
			if v.Confidence >= stack.Firm {
				server = v.Name
				break
			}
		}
	}
	ciphers := opensslCiphers(final.Suites[tlsprobe.TLS12])
	if ciphers == "" && final.Supports(tlsprobe.TLS12) {
		return "", ""
	}
	var protos []string
	for _, v := range final.Versions {
		protos = append(protos, strings.ReplaceAll(tlsprobe.VersionName(v), " ", "v"))
	}
	// One list serves TLS 1.2's curves and TLS 1.3's groups.
	curves := curveNames(append(slices.Clone(final.Groups13), final.Groups12...))
	dhe := slices.ContainsFunc(final.Suites[tlsprobe.TLS12], func(id uint16) bool {
		s, ok := reg.Suite(id)
		return ok && s.DHE()
	})
	switch server {
	case "nginx":
		cfg := "ssl_protocols " + strings.Join(protos, " ") + ";\n"
		if ciphers != "" {
			cfg += "ssl_ciphers " + ciphers + ";\n"
		}
		if curves != "" {
			cfg += "ssl_ecdh_curve " + curves + ";\n"
		}
		if dhe {
			cfg += "ssl_dhparam /path/to/ffdhe2048.pem;  # RFC 7919's group\n"
		}
		if sigalgs {
			cfg += "ssl_conf_command SignatureAlgorithms " + strongSigAlgs + ";\n"
		}
		return server, cfg + "ssl_prefer_server_ciphers off;"
	case "apache":
		cfg := "SSLProtocol -all +" + strings.Join(protos, " +") + "\n"
		if ciphers != "" {
			cfg += "SSLCipherSuite " + ciphers + "\n"
		}
		if curves != "" {
			cfg += "SSLOpenSSLConfCmd Curves " + curves + "\n"
		}
		if sigalgs {
			cfg += "SSLOpenSSLConfCmd SignatureAlgorithms " + strongSigAlgs + "\n"
		}
		return server, cfg + "SSLHonorCipherOrder off"
	case "haproxy":
		cfg := "ssl-default-bind-options ssl-min-ver " + protos[0] + "\n"
		if ciphers != "" {
			cfg += "ssl-default-bind-ciphers " + ciphers + "\n"
		}
		if curves != "" {
			cfg += "ssl-default-bind-curves " + curves
		}
		return server, strings.TrimSpace(cfg)
	}
	return "", ""
}

// strongSigAlgs are OpenSSL's names for the handshake signatures to allow:
// SHA-256 and better.
const strongSigAlgs = "ECDSA+SHA256:ECDSA+SHA384:ECDSA+SHA512:ed25519:RSA-PSS+SHA256:RSA-PSS+SHA384:RSA-PSS+SHA512:" +
	"RSA+SHA256:RSA+SHA384:RSA+SHA512"

// curveNames is OpenSSL's names for groups, in order and once each, or ""
// for one it doesn't name here.
func curveNames(groups []uint16) string {
	names := map[uint16]string{29: "X25519", 23: "prime256v1", 24: "secp384r1", 25: "secp521r1", 30: "X448", 0x11EC: "X25519MLKEM768"}
	var out []string
	for _, g := range groups {
		n, ok := names[g]
		if !ok {
			return ""
		}
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return strings.Join(out, ":")
}
