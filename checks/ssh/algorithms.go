package ssh

import (
	"context"
	"slices"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Algorithms{}) }

const (
	ruleKexWeak     = "ssh.kex.weak"
	ruleKexNoPQ     = "ssh.kex.no-post-quantum"
	ruleCipherWeak  = "ssh.cipher.weak"
	ruleCipherCBC   = "ssh.cipher.cbc"
	ruleMACWeak     = "ssh.mac.weak"
	ruleMACSHA1     = "ssh.mac.sha1"
	ruleHostKeySHA1 = "ssh.hostkey-alg.sha1"
	ruleTerrapin    = "ssh.terrapin"
)

var (
	// weakKex: SHA-1, or a 1024-bit group.
	weakKex = func(a string) bool {
		return strings.HasSuffix(a, "-sha1") || strings.Contains(a, "sha1-") || a == "diffie-hellman-group1-sha1" ||
			strings.HasPrefix(a, "gss-group1") || a == "rsa1024-sha1"
	}
	weakCiphers = []string{"3des-cbc", "arcfour", "arcfour128", "arcfour256", "blowfish-cbc", "cast128-cbc", "des-cbc",
		"des-cbc@ssh.com", "rijndael-cbc@lysator.liu.se", "idea-cbc", "none"}
	weakMAC = func(a string) bool {
		return strings.Contains(a, "md5") || strings.Contains(a, "-96") || a == "none" || strings.HasPrefix(a, "umac-32")
	}
	sha1MAC = func(a string) bool {
		return a == "hmac-sha1" || a == "hmac-sha1-etm@openssh.com"
	}
	pqKex = func(a string) bool {
		return strings.HasPrefix(a, "sntrup761x25519") || strings.HasPrefix(a, "mlkem") || strings.Contains(a, "kyber")
	}
)

// Algorithms reports the weak algorithms in the server's key exchange
// offer, and Terrapin (CVE-2023-48795): ChaCha20-Poly1305, or a CBC cipher
// with an encrypt-then-MAC MAC, offered without the strict key exchange
// that fixes it.
type Algorithms struct{}

func (Algorithms) Meta() engine.Meta {
	return engine.Meta{
		ID:   "ssh.algorithms",
		Name: "SSH algorithms",
		Description: "Reports weak key exchange, cipher, MAC, and host key signature algorithms in the server's offer, " +
			"no post-quantum key exchange, and Terrapin (CVE-2023-48795).",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Passive,
		Tags:          []string{"ssh"},
		Rules:         []string{ruleKexWeak, ruleKexNoPQ, ruleCipherWeak, ruleCipherCBC, ruleMACWeak, ruleMACSHA1, ruleHostKeySHA1, ruleTerrapin},
	}
}

func pick(list []string, f func(string) bool) []string {
	var out []string
	for _, a := range list {
		if f(a) {
			out = append(out, a)
		}
	}
	return out
}

func (Algorithms) Run(_ context.Context, env *engine.Env) error {
	s, ok := engine.Get(env.KB, serverFact)
	if !ok || s.Kex == nil {
		return nil
	}
	k := s.Kex
	report := func(rule string, algs []string, what string) {
		if len(algs) > 0 {
			emit(env, rule, finding.ConfidenceCertain, "", strings.Join(algs, ", "),
				map[string]string{"algorithms": strings.Join(algs, ", "), "how": "the server offers " + what})
		}
	}
	report(ruleKexWeak, pick(k.Kex, weakKex), "key exchange with SHA-1 or a 1024-bit group")
	report(ruleCipherWeak, pick(k.Ciphers, func(a string) bool { return slices.Contains(weakCiphers, a) }), "broken or obsolete ciphers")
	report(ruleCipherCBC, pick(k.Ciphers, func(a string) bool { return strings.HasSuffix(a, "-cbc") && !slices.Contains(weakCiphers, a) }),
		"CBC mode ciphers")
	report(ruleMACWeak, pick(k.MACs, weakMAC), "MD5, truncated, or no MACs")
	report(ruleMACSHA1, pick(k.MACs, sha1MAC), "SHA-1 MACs")
	report(ruleHostKeySHA1, pick(k.HostKey, func(a string) bool { return a == "ssh-rsa" || a == "ssh-dss" }),
		"host key signatures with SHA-1 (ssh-rsa, ssh-dss)")
	if len(pick(k.Kex, pqKex)) == 0 && len(k.Kex) > 0 {
		emit(env, ruleKexNoPQ, finding.ConfidenceCertain, "", "", map[string]string{"kex": strings.Join(k.Kex, ", "),
			"how": "no post-quantum key exchange (mlkem768x25519-sha256, sntrup761x25519-sha512) is offered"})
	}
	// Terrapin: the vulnerable modes, without strict KEX.
	var vulnerable []string
	if slices.Contains(k.Ciphers, "chacha20-poly1305@openssh.com") {
		vulnerable = append(vulnerable, "chacha20-poly1305@openssh.com")
	}
	cbc := pick(k.Ciphers, func(a string) bool { return strings.HasSuffix(a, "-cbc") })
	etm := pick(k.MACs, func(a string) bool { return strings.HasSuffix(a, "-etm@openssh.com") })
	if len(cbc) > 0 && len(etm) > 0 {
		vulnerable = append(vulnerable, cbc[0]+" with "+etm[0])
	}
	if len(vulnerable) > 0 && !slices.Contains(k.Kex, "kex-strict-s-v00@openssh.com") {
		emit(env, ruleTerrapin, finding.ConfidenceCertain, "", vulnerable[0], map[string]string{
			"modes": strings.Join(vulnerable, ", "),
			"how":   "the server offers " + strings.Join(vulnerable, " and ") + " without strict key exchange (kex-strict-s-v00@openssh.com)"})
	}
	return nil
}
