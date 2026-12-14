package ssh

import (
	"context"
	"errors"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/sshx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Server{}) }

const ruleSSH1 = "ssh.protocol.v1"

// Server reads the server's identification and key exchange offer, for
// the other SSH checks, and reports protocol 1.
type Server struct{}

func (Server) Meta() engine.Meta {
	return engine.Meta{
		ID:            "ssh.server",
		Name:          "SSH server",
		Description:   "Reads the server's identification (software, version, protocol) and its key exchange offer.",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Safe,
		Required:      true,
		Tags:          []string{"ssh"},
		Rules:         []string{ruleSSH1},
		Observes:      []string{"ssh.server", "ssh.algorithms"},
	}
}

func (Server) Run(ctx context.Context, env *engine.Env) error {
	if env.Target.Scheme != "ssh" {
		return nil // not an SSH target (yawast ssh's are ssh://host:port)
	}
	s, err := sshx.Probe(ctx, dialer(env), timeout)
	if err != nil {
		return errors.New("no SSH server answered at " + addr(env) + ": " + err.Error())
	}
	engine.Set(env.KB, serverFact, s)
	b := s.Banner
	data := map[string]string{"banner": b.Raw, "protocol": b.Proto, "software": b.Software}
	if b.Comments != "" {
		data["comments"] = b.Comments
	}
	if b.Version != "" {
		data["version"] = b.Version
	}
	if len(b.PreLines) > 0 {
		data["before_banner"] = strings.Join(b.PreLines, " / ")
	}
	env.Observe(finding.Observation{Kind: "ssh.server", Subject: addr(env), Value: b.Product, Data: data})
	if k := s.Kex; k != nil {
		env.Observe(finding.Observation{Kind: "ssh.algorithms", Subject: addr(env), Data: map[string]string{
			"kex": strings.Join(k.Kex, ","), "host_key": strings.Join(k.HostKey, ","), "ciphers": strings.Join(k.Ciphers, ","),
			"macs": strings.Join(k.MACs, ","), "compression": strings.Join(k.Compression, ","),
		}})
	}
	if b.SSH1() {
		how := "the server identifies as protocol " + b.Proto
		if b.Proto == "1.99" {
			how += " (both 1 and 2)"
		}
		emit(env, ruleSSH1, finding.ConfidenceCertain, "", b.Raw, map[string]string{"banner": b.Raw, "how": how})
	}
	return nil
}
