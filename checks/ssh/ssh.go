// Package ssh holds the checks of yawast ssh: what an SSH server shows
// before anyone signs in, and the known weaknesses that follow from it.
package ssh

import (
	"context"
	"net"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/sshx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// Facts the SSH checks share.
var (
	serverFact   = engine.NewKey[*sshx.Server]("ssh.server")
	hostKeysFact = engine.NewKey[[]gossh.PublicKey]("ssh.hostkeys")
	authFact     = engine.NewKey[*sshx.Auth]("ssh.auth")
	ssholeFact   = engine.NewKey[*ssholeResult]("ssh.sshole")
)

// timeout bounds each connection.
const timeout = 15 * time.Second

func addr(env *engine.Env) string { return env.Target.Host }

func dialer(env *engine.Env) sshx.Dial {
	return func(ctx context.Context) (net.Conn, error) { return env.HTTP.DialDirect(ctx, addr(env)) }
}

func location(env *engine.Env) finding.Location {
	return finding.Location{URL: "ssh://" + addr(env)}
}

func emit(env *engine.Env, rule string, conf finding.Confidence, key, highlight string, data map[string]string) {
	env.Emit(finding.Finding{RuleID: rule, Confidence: conf, Location: location(env), Key: key,
		Evidence: finding.Evidence{Highlight: highlight, Data: data}})
}
