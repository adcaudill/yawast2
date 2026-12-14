package ssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	gossh "golang.org/x/crypto/ssh"

	"github.com/adcaudill/yawast2/internal/dnsx/dnsxtest"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

type keySeed struct{ k gossh.PublicKey }

func (keySeed) Meta() engine.Meta {
	return engine.Meta{ID: "test.keys", Name: "keys", Description: "test fixture", Phase: engine.PhaseRecon, Tags: []string{"ssh"}}
}
func (c keySeed) Run(_ context.Context, env *engine.Env) error {
	engine.Set(env.KB, hostKeysFact, []gossh.PublicKey{c.k})
	return nil
}

func TestSSHFP(t *testing.T) {
	t.Parallel()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, err := gossh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(k.Marshal())
	good := "host.test. 300 IN SSHFP 4 2 " + hex.EncodeToString(sum[:])
	bad := "host.test. 300 IN SSHFP 4 2 " + hex.EncodeToString(make([]byte, 32))
	sig := "host.test. 300 IN RRSIG SSHFP 13 2 300 20300101000000 20200101000000 12345 test. AAAA"
	for _, c := range []struct {
		name    string
		records []string
		want    string
	}{
		{"none", nil, "ssh.sshfp.missing/certain"},
		{"mismatch", []string{bad}, "ssh.sshfp.mismatch/certain"},
		{"unsigned", []string{good}, "ssh.sshfp.unsigned/certain"},
		{"signed", []string{good, sig}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			dnsSrv := dnsxtest.Start(t, append([]string{"host.test. 300 IN A 127.0.0.1"}, c.records...)...)
			rep := enginetest.RunWith(t, "ssh://host.test:22", engine.Safe, engine.Settings{DNS: dnsSrv.Client()}, keySeed{k}, SSHFP{})
			if got := ruleIDs(rep); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}
