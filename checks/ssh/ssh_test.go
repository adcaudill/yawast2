package ssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"net"
	"sort"
	"strings"
	"testing"

	gossh "golang.org/x/crypto/ssh"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/sshx"
	"github.com/adcaudill/yawast2/internal/versions"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// seed puts a probe's result in the knowledge base, for the passive checks.
type seed struct{ s *sshx.Server }

func (seed) Meta() engine.Meta {
	return engine.Meta{ID: "test.seed", Name: "seed", Description: "test fixture", Phase: engine.PhaseRecon, Tags: []string{"ssh"}}
}
func (c seed) Run(_ context.Context, env *engine.Env) error {
	engine.Set(env.KB, serverFact, c.s)
	return nil
}

func ruleIDs(rep *finding.Report) string {
	var out []string
	for _, f := range rep.Findings {
		out = append(out, f.RuleID+"/"+f.Confidence.String())
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

func TestAlgorithms(t *testing.T) {
	old := &sshx.Server{Kex: &sshx.KexInit{
		Kex:     []string{"curve25519-sha256", "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1"},
		HostKey: []string{"rsa-sha2-512", "ssh-rsa", "ssh-dss"},
		Ciphers: []string{"chacha20-poly1305@openssh.com", "aes128-ctr", "aes128-cbc", "3des-cbc", "arcfour"},
		MACs:    []string{"hmac-sha2-256-etm@openssh.com", "hmac-sha1", "hmac-md5", "hmac-sha1-96"},
	}}
	rep := enginetest.Run(t, "ssh://127.0.0.1:1", engine.Safe, seed{old}, Algorithms{})
	want := "ssh.cipher.cbc/certain ssh.cipher.weak/certain ssh.hostkey-alg.sha1/certain ssh.kex.no-post-quantum/certain " +
		"ssh.kex.weak/certain ssh.mac.sha1/certain ssh.mac.weak/certain ssh.terrapin/certain"
	if got := ruleIDs(rep); got != want {
		t.Errorf("old server:\n got %s\nwant %s", got, want)
	}
	modern := &sshx.Server{Kex: &sshx.KexInit{
		Kex:     []string{"mlkem768x25519-sha256", "curve25519-sha256", "kex-strict-s-v00@openssh.com"},
		HostKey: []string{"ssh-ed25519", "rsa-sha2-512"},
		Ciphers: []string{"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"},
		MACs:    []string{"hmac-sha2-256-etm@openssh.com"},
	}}
	if got := ruleIDs(enginetest.Run(t, "ssh://127.0.0.1:1", engine.Safe, seed{modern}, Algorithms{})); got != "" {
		t.Errorf("modern server: %s", got)
	}
}

func TestVulnerabilities(t *testing.T) {
	for _, c := range []struct{ banner, want string }{
		{"SSH-2.0-OpenSSH_9.6p1", "ssh.openssh.cve-2024-6387/firm ssh.openssh.cve-2025-26466/firm"},
		{"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.2", "ssh.openssh.cve-2024-6387/firm ssh.openssh.cve-2025-26466/tentative"},
		{"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", "ssh.openssh.cve-2025-26466/tentative"},
		{"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2", "ssh.openssh.cve-2024-6387/firm"},
		{"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", ""},
		{"SSH-2.0-OpenSSH_8.7", "ssh.openssh.cve-2024-6387/firm"},
		{"SSH-2.0-OpenSSH_9.1p1", "ssh.openssh.cve-2023-25136/firm ssh.openssh.cve-2024-6387/firm"},
		{"SSH-2.0-OpenSSH_7.4", "ssh.openssh.user-enumeration/firm"},
		{"SSH-2.0-OpenSSH_9.9p2", ""},
		{"SSH-2.0-OpenSSH_9.9", "ssh.openssh.cve-2025-26466/tentative"},
		{"SSH-2.0-OpenSSH_9.3", "ssh.openssh.cve-2024-6387/firm"},
		{"SSH-2.0-OpenSSH_10.0", ""},
		{"SSH-2.0-libssh-0.7.5", "ssh.libssh.cve-2018-10933/firm"},
		{"SSH-2.0-libssh_0.8.4", ""},
		{"SSH-2.0-Erlang/5.2.9", "ssh.erlang.cve-2025-32433/firm"},
		{"SSH-2.0-Erlang/5.2.10", ""},
		{"SSH-2.0-Erlang/5.1.4.7", "ssh.erlang.cve-2025-32433/firm"},
		{"SSH-2.0-dropbear_2016.73", "ssh.dropbear.cve-2016-7406/firm"},
		{"SSH-2.0-dropbear_2022.83", ""},
	} {
		b, _ := sshx.ParseBanner(c.banner)
		rep := enginetest.Run(t, "ssh://127.0.0.1:1", engine.Safe, seed{&sshx.Server{Banner: b}}, Vulnerabilities{})
		if got := ruleIDs(rep); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.banner, got, c.want)
		}
	}
}

// TestEndToEnd runs the checks against an x/crypto server with a 1024-bit
// RSA key and an Ed25519 key, password sign-in, and an old OpenSSH banner.
func TestEndToEnd(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // a weak key on purpose
	_, ek, _ := ed25519.GenerateKey(rand.Reader)
	cfg := &gossh.ServerConfig{
		ServerVersion:    "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
		PasswordCallback: func(gossh.ConnMetadata, []byte) (*gossh.Permissions, error) { return nil, gossh.ErrNoAuth },
	}
	for _, k := range []any{rk, ek} {
		s, err := gossh.NewSignerFromKey(k)
		if err != nil {
			t.Fatal(err)
		}
		cfg.AddHostKey(s)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				if sc, chans, reqs, err := gossh.NewServerConn(c, cfg); err == nil {
					go gossh.DiscardRequests(reqs)
					for ch := range chans {
						_ = ch.Reject(gossh.Prohibited, "")
					}
					_ = sc.Close()
				}
			}()
		}
	}()
	rep := enginetest.Run(t, "ssh://"+l.Addr().String(), engine.Safe, Server{}, Algorithms{}, HostKeys{}, Auth{}, Vulnerabilities{})
	got := ruleIDs(rep)
	for _, want := range []string{"ssh.hostkey.weak/certain", "ssh.auth.password/firm", "ssh.openssh.cve-2024-6387/firm"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %s in %s", want, got)
		}
	}
	kinds := map[string]int{}
	for _, o := range rep.Observations {
		kinds[o.Kind]++
	}
	if kinds["ssh.server"] != 1 || kinds["ssh.algorithms"] != 1 || kinds["ssh.hostkey"] != 2 || kinds["ssh.auth"] != 1 {
		t.Errorf("observations: %v", kinds)
	}
}

func TestSoftware(t *testing.T) {
	db, err := versions.Parse([]byte(`{"format": 1, "products": {
		"openssh": {"latest": "10.6", "older": "outdated"}, "dropbear": {"latest": "2026.95", "older": "outdated"}}}`), "fixture")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ banner, want string }{
		{"SSH-2.0-OpenSSH_9.3", "software.outdated/firm"},
		{"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.18", "software.outdated/tentative"},
		{"SSH-2.0-OpenSSH_10.6", ""},
		{"SSH-2.0-dropbear_2022.83", "software.outdated/firm"},
		{"SSH-2.0-Erlang/5.2.9", ""},
	} {
		b, _ := sshx.ParseBanner(c.banner)
		rep := enginetest.RunWith(t, "ssh://127.0.0.1:1", engine.Safe, engine.Settings{Versions: db}, seed{&sshx.Server{Banner: b}}, Software{})
		if got := ruleIDs(rep); got != c.want {
			t.Errorf("%s: got %q, want %q", c.banner, got, c.want)
		}
	}
}

// TestNotSSHTarget: on a web target (all checks run, as in the integration
// suite), the SSH checks do nothing, and don't fail.
func TestNotSSHTarget(t *testing.T) {
	rep := enginetest.Run(t, "http://127.0.0.1:1/", engine.Safe, Server{}, Algorithms{}, HostKeys{}, Auth{}, Vulnerabilities{}, Software{}, SSHFP{})
	for _, c := range rep.Checks {
		if c.Status == finding.CheckError {
			t.Errorf("%s: %s", c.ID, c.Reason)
		}
	}
	if len(rep.Findings) != 0 || rep.Incomplete != "" {
		t.Errorf("findings %v, incomplete %q", ruleIDs(rep), rep.Incomplete)
	}
}
