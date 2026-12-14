package ssh

import (
	"context"
	"crypto/sha1" //nolint:gosec // SSHFP fingerprint type 1 is SHA-1
	"crypto/sha256"
	"encoding/hex"
	"net"
	"strings"

	"github.com/miekg/dns"
	gossh "golang.org/x/crypto/ssh"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(SSHFP{}) }

const (
	ruleSSHFPMissing  = "ssh.sshfp.missing"
	ruleSSHFPMismatch = "ssh.sshfp.mismatch"
	ruleSSHFPUnsigned = "ssh.sshfp.unsigned"
)

// SSHFP compares the host's SSHFP records (RFC 4255) with its host keys:
// none published, none matching a key the server shows, or matching but
// in a zone without DNSSEC (clients ignore them then).
type SSHFP struct{}

func (SSHFP) Meta() engine.Meta {
	return engine.Meta{
		ID:   "ssh.sshfp",
		Name: "SSHFP records",
		Description: "Looks up the host's SSHFP records and compares them with its host keys: none published, none " +
			"matching, or published without DNSSEC.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Passive,
		After:         []string{"ssh.hostkeys"},
		Tags:          []string{"ssh"},
		Rules:         []string{ruleSSHFPMissing, ruleSSHFPMismatch, ruleSSHFPUnsigned},
	}
}

// sshfpAlgorithm is the SSHFP algorithm number of a host key type.
func sshfpAlgorithm(t string) uint8 {
	switch {
	case t == "ssh-rsa":
		return 1
	case t == "ssh-dss":
		return 2
	case strings.HasPrefix(t, "ecdsa-sha2-"):
		return 3
	case t == "ssh-ed25519":
		return 4
	case t == "ssh-ed448":
		return 6
	}
	return 0
}

// matches reports whether an SSHFP record is a key's fingerprint.
func matches(r *dns.SSHFP, k gossh.PublicKey) bool {
	if r.Algorithm != sshfpAlgorithm(k.Type()) {
		return false
	}
	var sum []byte
	switch r.Type {
	case 1:
		s := sha1.Sum(k.Marshal()) //nolint:gosec // SSHFP fingerprint type 1
		sum = s[:]
	case 2:
		s := sha256.Sum256(k.Marshal())
		sum = s[:]
	default:
		return false
	}
	return strings.EqualFold(r.FingerPrint, hex.EncodeToString(sum))
}

func (SSHFP) Run(ctx context.Context, env *engine.Env) error {
	host := env.Target.Hostname()
	keys, _ := engine.Get(env.KB, hostKeysFact)
	if net.ParseIP(host) != nil || len(keys) == 0 || env.Settings.DNS == nil {
		return nil
	}
	rrs, signed, err := env.Settings.DNS.Signed(ctx, dns.Fqdn(host), dns.TypeSSHFP)
	if err != nil {
		env.Note("SSHFP records not read: " + err.Error())
		return nil
	}
	var recs []*dns.SSHFP
	for _, rr := range rrs {
		if r, ok := rr.(*dns.SSHFP); ok {
			recs = append(recs, r)
		}
	}
	if len(recs) == 0 {
		emit(env, ruleSSHFPMissing, finding.ConfidenceCertain, "", host, map[string]string{"host": host,
			"how": host + " publishes no SSHFP records"})
		return nil
	}
	matched := 0
	for _, k := range keys {
		for _, r := range recs {
			if matches(r, k) {
				matched++
				break
			}
		}
	}
	var listed []string
	for _, r := range recs {
		listed = append(listed, strings.TrimPrefix(r.String(), r.Hdr.String()))
	}
	switch {
	case matched == 0:
		emit(env, ruleSSHFPMismatch, finding.ConfidenceCertain, "", host, map[string]string{"host": host,
			"records": strings.Join(listed, "; "), "how": "none of " + host + "'s SSHFP records is a fingerprint of the host keys the server shows"})
	case !signed:
		emit(env, ruleSSHFPUnsigned, finding.ConfidenceCertain, "", host, map[string]string{"host": host,
			"records": strings.Join(listed, "; "), "how": host + "'s SSHFP records match, but the zone isn't signed with DNSSEC, so clients won't trust them"})
	}
	return nil
}
