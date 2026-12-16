package starttls

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/tlsx/tlsxtest"
)

// injectionServer is an SMTP server that, after STARTTLS, runs the
// commands it had already read (mode "run", as Postfix before 2.7.3 did,
// CVE-2011-0411), discards them ("discard", as 2.7.3 does), or reads them
// as the start of the TLS handshake ("tls", as Dovecot does, refusing them
// with an alert).
func injectionServer(t *testing.T, mode string) string {
	t.Helper()
	root := tlsxtest.NewRoot(t, "Injection Root")
	key := tlsxtest.Key(t)
	leaf, _ := root.Issue(t, tlsxtest.Template("mail.test"), key)
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				r := bufio.NewReader(c)
				_, _ = io.WriteString(c, "220 mail.test ESMTP\r\n")
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
					case strings.HasPrefix(cmd, "EHLO"):
						_, _ = io.WriteString(c, "250-mail.test\r\n250 STARTTLS\r\n")
					case cmd == "STARTTLS":
						_, _ = io.WriteString(c, "220 2.0.0 Ready to start TLS\r\n")
						pending, _ := r.Peek(r.Buffered())
						pending = append([]byte(nil), pending...)
						if mode == "tls" {
							// The command isn't a ClientHello: OpenSSL (under
							// Dovecot) refuses it with a fatal alert, as here.
							_, _ = c.Write([]byte{21, 3, 3, 0, 2, 2, 80})
							return
						}
						_, _ = r.Discard(len(pending))
						tc := tls.Server(bufferedConn{c, r}, cfg)
						if tc.Handshake() != nil {
							return
						}
						if mode == "run" && strings.Contains(string(pending), "NOOP") {
							_, _ = io.WriteString(tc, "250 2.0.0 Ok\r\n")
						}
						_, _ = io.Copy(io.Discard, tc) // wait for the client
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func TestInjection(t *testing.T) {
	for _, c := range []struct {
		mode       string
		vulnerable bool
		discarded  string
	}{{"run", true, ""}, {"discard", false, ""}, {"tls", false, "read as the start of the TLS handshake, and refused"}} {
		conn, err := net.Dial("tcp", injectionServer(t, c.mode))
		if err != nil {
			t.Fatal(err)
		}
		res, err := Injection(context.Background(), conn, "smtp", "mail.test")
		_ = conn.Close()
		if err != nil || res.Vulnerable != c.vulnerable || res.Command != "NOOP" || res.Discarded != c.discarded {
			t.Errorf("%s: %+v, %v", c.mode, res, err)
		}
		if c.vulnerable && res.Reply != "250 2.0.0 Ok" {
			t.Errorf("reply %q", res.Reply)
		}
	}
}

func TestInjectionCommands(t *testing.T) {
	for _, p := range []string{"smtp", "lmtp", "imap", "pop3", "ftp", "nntp", "sieve"} {
		if cmd, ok := injectionCommand(p); cmd == "" || ok == nil || !Injectable(p) {
			t.Errorf("%s: no command", p)
		}
	}
	if cmd, _ := injectionCommand("mysql"); cmd != "" || Injectable("mysql") {
		t.Error("mysql isn't line-based")
	}
	cmd, ok := injectionCommand("sieve")
	tag := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(cmd), `NOOP "`), `"`)
	if !ok(`OK (TAG "`+tag+`") "Done"`) || ok(`OK "Done"`) {
		t.Errorf("sieve's answer isn't recognized by its tag (%q)", tag)
	}
}
