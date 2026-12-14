package ssh

import (
	"context"
	"crypto/rsa"
	"strconv"
	"strings"

	gossh "golang.org/x/crypto/ssh"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/sshx"
	"github.com/adcaudill/yawast2/internal/tlsx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(HostKeys{}) }

const (
	ruleHostKeyWeak   = "ssh.hostkey.weak"
	ruleHostKeyROCA   = "ssh.hostkey.roca"
	ruleHostKeyDebian = "ssh.hostkey.debian-weak"
)

// HostKeys fetches each of the server's host keys (one handshake per key
// type, stopped once the key is seen) and reports weak ones: RSA under
// 2048 bits, DSA, ROCA (CVE-2017-15361), and Debian's broken OpenSSL
// (CVE-2008-0166, with --debian-weak-keys). Each key's fingerprint is
// recorded.
type HostKeys struct{}

func (HostKeys) Meta() engine.Meta {
	return engine.Meta{
		ID:   "ssh.hostkeys",
		Name: "SSH host keys",
		Description: "Fetches each of the server's host keys, records their fingerprints, and reports RSA keys under 2048 " +
			"bits, DSA keys, ROCA keys, and Debian's weak keys.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"ssh"},
		Rules:         []string{ruleHostKeyWeak, ruleHostKeyROCA, ruleHostKeyDebian},
		Observes:      []string{"ssh.hostkey"},
	}
}

// keyType is the key a host key algorithm signs with: the RSA ones share
// a key.
func keyType(alg string) string {
	switch alg {
	case "rsa-sha2-256", "rsa-sha2-512", "ssh-rsa":
		return "ssh-rsa"
	}
	return alg
}

func (HostKeys) Run(ctx context.Context, env *engine.Env) error {
	s, ok := engine.Get(env.KB, serverFact)
	if !ok || s.Kex == nil {
		return nil
	}
	seen := map[string]bool{}
	var keys []gossh.PublicKey
	for _, alg := range s.Kex.HostKey {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		t := keyType(alg)
		if seen[t] || strings.Contains(alg, "-cert-v01@") {
			continue
		}
		seen[t] = true
		k, err := sshx.HostKey(ctx, dialer(env), alg, timeout)
		if err != nil {
			env.Log.Debug("host key", "alg", alg, "err", err)
			continue
		}
		keys = append(keys, k)
		inspect(env, k)
	}
	engine.Set(env.KB, hostKeysFact, keys)
	return nil
}

// inspect records a host key and reports its weaknesses.
func inspect(env *engine.Env, k gossh.PublicKey) {
	fp := gossh.FingerprintSHA256(k)
	data := map[string]string{"type": k.Type(), "fingerprint": fp}
	var pub any
	if ck, ok := k.(gossh.CryptoPublicKey); ok {
		pub = ck.CryptoPublicKey()
	}
	bits := 0
	if pub != nil {
		_, bits, _ = tlsx.KeyInfo(pub)
		if bits > 0 {
			data["bits"] = strconv.Itoa(bits)
		}
	}
	env.Observe(finding.Observation{Kind: "ssh.hostkey", Subject: addr(env), Value: k.Type(), Data: data})
	base := func(extra map[string]string) map[string]string {
		out := map[string]string{"type": k.Type(), "fingerprint": fp}
		if bits > 0 {
			out["bits"] = strconv.Itoa(bits)
		}
		for kk, v := range extra {
			out[kk] = v
		}
		return out
	}
	switch {
	case k.Type() == "ssh-dss":
		emit(env, ruleHostKeyWeak, finding.ConfidenceCertain, k.Type(), fp, base(map[string]string{
			"how": "a DSA host key: 1024 bits, SHA-1 signatures, removed from OpenSSH"}))
	case k.Type() == "ssh-rsa" && bits > 0 && bits < 2048:
		emit(env, ruleHostKeyWeak, finding.ConfidenceCertain, k.Type(), fp, base(map[string]string{
			"how": "an RSA host key of " + strconv.Itoa(bits) + " bits, under 2048"}))
	}
	if rk, ok := pub.(*rsa.PublicKey); ok {
		if tlsx.ROCA(rk) {
			emit(env, ruleHostKeyROCA, finding.ConfidenceCertain, k.Type(), fp, base(map[string]string{
				"how": "the RSA key has the structure of keys from Infineon's flawed library (ROCA)"}))
		}
		if w := env.Settings.DebianWeakKeys; w != nil && w.Has(rk) {
			emit(env, ruleHostKeyDebian, finding.ConfidenceCertain, k.Type(), fp, base(map[string]string{
				"how": "the RSA key is on Debian's list of keys its broken OpenSSL made (CVE-2008-0166)"}))
		}
	}
}
