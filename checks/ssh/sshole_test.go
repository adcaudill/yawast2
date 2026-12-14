package ssh

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	gossh "golang.org/x/crypto/ssh"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// ssholeServer answers as sshd on musl without PAM: with vulnerable,
// "alpine" (password field "*") signs in with a password of 257 to 1024
// bytes, from a connection's second attempt. It counts attempts.
func ssholeServer(t *testing.T, banner string, vulnerable bool) (string, *atomic.Int32) {
	t.Helper()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := gossh.NewSignerFromKey(k)
	var attempts atomic.Int32
	var mu sync.Mutex
	perConn := map[string]int{}
	cfg := &gossh.ServerConfig{
		ServerVersion: banner,
		PasswordCallback: func(c gossh.ConnMetadata, pw []byte) (*gossh.Permissions, error) {
			attempts.Add(1)
			mu.Lock()
			perConn[string(c.SessionID())]++
			n := perConn[string(c.SessionID())]
			mu.Unlock()
			if vulnerable && c.User() == "alpine" && n >= 2 && len(pw) >= 257 && len(pw) <= 1024 {
				return nil, nil
			}
			return nil, gossh.ErrNoAuth
		},
	}
	cfg.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				sc, chans, reqs, err := gossh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go gossh.DiscardRequests(reqs)
				for ch := range chans {
					t.Error("a channel was opened after signing in")
					_ = ch.Reject(gossh.Prohibited, "")
				}
				_ = sc.Close()
			}()
		}
	}()
	return l.Addr().String(), &attempts
}

func ssholeFindings(rep *finding.Report) []finding.Finding {
	var out []finding.Finding
	for _, f := range rep.Findings {
		if f.RuleID == ruleSSHole {
			out = append(out, f)
		}
	}
	return out
}

func TestSSHole(t *testing.T) {
	t.Parallel()
	checks := func() []engine.Check { return []engine.Check{Server{}, Auth{}, SSHole{}, Vulnerabilities{}} }
	for _, c := range []struct {
		name, banner string
		vulnerable   bool
		level        engine.Intrusiveness
		want         finding.Confidence
		n            int
		tried        bool
	}{
		{"vulnerable, dangerous", "SSH-2.0-OpenSSH_9.9", true, engine.Dangerous, finding.ConfidenceCertain, 1, true},
		{"not vulnerable, dangerous", "SSH-2.0-OpenSSH_9.9", false, engine.Dangerous, finding.ConfidenceTentative, 1, true},
		{"safe level: version only", "SSH-2.0-OpenSSH_9.9", true, engine.Safe, finding.ConfidenceTentative, 1, false},
		{"a glibc distribution", "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", true, engine.Dangerous, 0, 0, false},
		{"fixed", "SSH-2.0-OpenSSH_10.6p2", true, engine.Dangerous, 0, 0, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			addr, attempts := ssholeServer(t, c.banner, c.vulnerable)
			// Selected as a scan selects them: by level.
			run, _, err := engine.Selection{MaxIntrusiveness: c.level}.Select(checks())
			if err != nil {
				t.Fatal(err)
			}
			rep := enginetest.Run(t, "ssh://"+addr, c.level, run...)
			fs := ssholeFindings(rep)
			if len(fs) != c.n || (c.n == 1 && fs[0].Confidence != c.want) {
				t.Fatalf("%+v", fs)
			}
			if c.vulnerable && c.level == engine.Dangerous && c.n == 1 && fs[0].Evidence.Data["account"] != "alpine" {
				t.Errorf("account: %v", fs[0].Evidence.Data)
			}
			if !c.tried && attempts.Load() != 0 {
				t.Errorf("%d password attempts where none should be made", attempts.Load())
			}
		})
	}
}
