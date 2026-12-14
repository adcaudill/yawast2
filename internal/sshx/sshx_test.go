package sshx

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestParseBanner(t *testing.T) {
	for _, c := range []struct{ line, product, version, comments, proto string }{
		{"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.4\r\n", "openssh", "9.6p1", "Ubuntu-3ubuntu13.4", "2.0"},
		{"SSH-2.0-OpenSSH_for_Windows_9.5", "openssh-windows", "9.5", "", "2.0"},
		{"SSH-2.0-dropbear_2022.83", "dropbear", "2022.83", "", "2.0"},
		{"SSH-2.0-libssh-0.7.5", "libssh", "0.7.5", "", "2.0"},
		{"SSH-2.0-libssh_0.10.6", "libssh", "0.10.6", "", "2.0"},
		{"SSH-2.0-Erlang/5.2.9", "erlang", "5.2.9", "", "2.0"},
		{"SSH-1.99-Cisco-1.25", "cisco", "1.25", "", "1.99"},
		{"SSH-2.0-ROSSSH", "mikrotik", "", "", "2.0"},
		{"SSH-2.0-Foo_1.2 bar", "foo", "1.2", "bar", "2.0"},
	} {
		b, err := ParseBanner(c.line)
		if err != nil || b.Product != c.product || b.Version != c.version || b.Comments != c.comments || b.Proto != c.proto {
			t.Errorf("%q: %+v %v", c.line, b, err)
		}
	}
	if _, err := ParseBanner("HTTP/1.1 400 Bad Request"); err == nil {
		t.Error("not SSH taken for SSH")
	}
}

// testServer serves SSH with x/crypto: password and keyboard-interactive
// auth that refuse, or none at all with noAuth.
func testServer(t *testing.T, noAuth bool) (Dial, ssh.PublicKey) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.4",
		NoClientAuth:  noAuth,
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			t.Error("a password was sent")
			return nil, ssh.ErrNoAuth
		},
		KeyboardInteractiveCallback: func(_ ssh.ConnMetadata, ch ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			ans, err := ch("", "", []string{"Password: "}, []bool{false})
			if err == nil && len(ans) > 0 {
				t.Error("an answer was sent")
			}
			return nil, ssh.ErrNoAuth
		},
		BannerCallback: func(ssh.ConnMetadata) string { return "Authorized use only" },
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
				sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					_ = ch.Reject(ssh.Prohibited, "")
				}
				_ = sc.Close()
			}()
		}
	}()
	return func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", l.Addr().String())
	}, signer.PublicKey()
}

func TestProbeHostKeyMethods(t *testing.T) {
	dial, want := testServer(t, false)
	ctx := context.Background()
	s, err := Probe(ctx, dial, 5*time.Second)
	if err != nil || s.Banner.Product != "openssh" || s.Kex == nil || !slices.Contains(s.Kex.HostKey, "ssh-ed25519") ||
		len(s.Kex.Ciphers) == 0 || !slices.Contains(s.Kex.Kex, "kex-strict-s-v00@openssh.com") {
		t.Fatalf("probe: %+v %v", s, err)
	}
	k, err := HostKey(ctx, dial, "ssh-ed25519", 5*time.Second)
	if err != nil || string(k.Marshal()) != string(want.Marshal()) {
		t.Errorf("host key: %v", err)
	}
	a, err := Methods(ctx, dial, "nobody-here", 5*time.Second)
	if err != nil || a.None || !slices.Equal(a.Methods, []string{"keyboard-interactive", "password"}) || a.Banner != "Authorized use only" ||
		len(a.Prompts) != 1 {
		t.Errorf("methods: %+v %v", a, err)
	}
}

func TestMethodsNone(t *testing.T) {
	dial, _ := testServer(t, true)
	a, err := Methods(context.Background(), dial, "anyone", 5*time.Second)
	if err != nil || !a.None {
		t.Errorf("none: %+v %v", a, err)
	}
}

// FuzzParseKexInit: no payload crashes the parser.
func FuzzParseKexInit(f *testing.F) {
	f.Add([]byte{20})
	f.Add(append(append([]byte{20}, make([]byte, 16)...), 0, 0, 0, 5, 'a', ',', 'b', 'c', 'd'))
	f.Add(append(append([]byte{20}, make([]byte, 16)...), 0xff, 0xff, 0xff, 0xff))
	f.Fuzz(func(_ *testing.T, p []byte) { _, _ = ParseKexInit(p) })
}
