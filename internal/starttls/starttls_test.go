package starttls

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/tlsx/tlsxtest"
)

// dialogue is a fake server's side of the STARTTLS exchange; it returns
// whether to continue with TLS.
type dialogue func(c net.Conn, r *bufio.Reader) bool

func expectLine(r *bufio.Reader, want string) bool {
	line, err := r.ReadString('\n')
	return err == nil && strings.TrimRight(line, "\r\n") == want
}

var servers = map[string]dialogue{
	"smtp": func(c net.Conn, r *bufio.Reader) bool {
		_, _ = io.WriteString(c, "220-mail.test ESMTP\r\n220 ready\r\n")
		if !expectLine(r, "EHLO [127.0.0.1]") {
			return false
		}
		_, _ = io.WriteString(c, "250-mail.test\r\n250-PIPELINING\r\n250-STARTTLS\r\n250 8BITMIME\r\n")
		if !expectLine(r, "STARTTLS") {
			return false
		}
		_, _ = io.WriteString(c, "220 2.0.0 go ahead\r\n")
		return true
	},
	"imap": func(c net.Conn, r *bufio.Reader) bool {
		_, _ = io.WriteString(c, "* OK [CAPABILITY IMAP4rev1 STARTTLS] ready\r\n")
		if !expectLine(r, "a1 STARTTLS") {
			return false
		}
		_, _ = io.WriteString(c, "a1 OK begin TLS\r\n")
		return true
	},
	"pop3": func(c net.Conn, r *bufio.Reader) bool {
		_, _ = io.WriteString(c, "+OK POP3 ready\r\n")
		if !expectLine(r, "STLS") {
			return false
		}
		_, _ = io.WriteString(c, "+OK begin TLS\r\n")
		return true
	},
	"ftp": func(c net.Conn, r *bufio.Reader) bool {
		_, _ = io.WriteString(c, "220-Welcome\r\n220 FTP ready\r\n")
		if !expectLine(r, "AUTH TLS") {
			return false
		}
		_, _ = io.WriteString(c, "234 AUTH TLS OK\r\n")
		return true
	},
	"ldap": func(c net.Conn, r *bufio.Reader) bool {
		req := make([]byte, len(ldapStartTLS))
		if _, err := io.ReadFull(r, req); err != nil || string(req) != string(ldapStartTLS) {
			return false
		}
		// ExtendedResponse: success, with the responseName.
		_, _ = c.Write(append([]byte{0x30, 0x24, 0x02, 0x01, 0x01, 0x78, 0x1f, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00, 0x8a, 0x16},
			"1.3.6.1.4.1.1466.20037"...))
		return true
	},
	"xmpp": func(c net.Conn, r *bufio.Reader) bool {
		if _, err := r.ReadString('>'); err != nil { // <?xml ...?>
			return false
		}
		if s, err := r.ReadString('>'); err != nil || !strings.Contains(s, "to='chat.test'") {
			return false
		}
		_, _ = io.WriteString(c, "<?xml version='1.0'?><stream:stream from='chat.test' id='1' version='1.0'>"+
			"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls></stream:features>")
		if s, err := r.ReadString('>'); err != nil || !strings.Contains(s, "<starttls") {
			return false
		}
		_, _ = io.WriteString(c, "<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
		return true
	},
	"lmtp": func(c net.Conn, r *bufio.Reader) bool {
		_, _ = io.WriteString(c, "220 mail.test Dovecot ready.\r\n")
		if !expectLine(r, "LHLO [127.0.0.1]") {
			return false
		}
		_, _ = io.WriteString(c, "250-mail.test\r\n250-8BITMIME\r\n250 STARTTLS\r\n")
		if !expectLine(r, "STARTTLS") {
			return false
		}
		_, _ = io.WriteString(c, "220 2.0.0 Begin TLS.\r\n")
		return true
	},
	"nntp": func(c net.Conn, r *bufio.Reader) bool {
		_, _ = io.WriteString(c, "200 news.test InterNetNews NNRP server INN 2.7.3 ready (posting ok)\r\n")
		if !expectLine(r, "STARTTLS") {
			return false
		}
		_, _ = io.WriteString(c, "382 Begin TLS negotiation now\r\n")
		return true
	},
	"sieve": func(c net.Conn, r *bufio.Reader) bool {
		_, _ = io.WriteString(c, "\"IMPLEMENTATION\" \"Dovecot Pigeonhole\"\r\n\"SASL\" \"\"\r\n\"STARTTLS\"\r\n\"VERSION\" \"1.0\"\r\nOK \"Dovecot ready.\"\r\n")
		if !expectLine(r, "STARTTLS") {
			return false
		}
		_, _ = io.WriteString(c, "OK \"Begin TLS negotiation now.\"\r\n")
		return true
	},
	"mysql": func(c net.Conn, r *bufio.Reader) bool {
		_, _ = c.Write(mysqlGreeting(true))
		head := make([]byte, 4+32)
		if _, err := io.ReadFull(r, head); err != nil || head[0] != 32 || head[3] != 1 || head[5]&0x08 == 0 {
			return false // an SSLRequest: 32 bytes, sequence 1, CLIENT_SSL
		}
		return true
	},
	"rdp": func(c net.Conn, r *bufio.Reader) bool {
		req := make([]byte, 19)
		if _, err := io.ReadFull(r, req); err != nil || req[5] != 0xe0 || req[11] != 1 {
			return false
		}
		// Connection Confirm with RDP_NEG_RSP selecting PROTOCOL_SSL.
		_, _ = c.Write([]byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x1f, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00})
		return true
	},
	"postgres": func(c net.Conn, r *bufio.Reader) bool {
		req := make([]byte, 8)
		if _, err := io.ReadFull(r, req); err != nil || string(req) != string(postgresSSLRequest) {
			return false
		}
		_, _ = c.Write([]byte{'S'})
		return true
	},
}

// bufferedConn serves reads from the dialogue's reader, so bytes it has
// buffered reach the TLS server.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func serve(t *testing.T, d dialogue) string {
	t.Helper()
	root := tlsxtest.NewRoot(t, "STARTTLS Root")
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
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				r := bufio.NewReader(c)
				if d(c, r) {
					_ = tls.Server(bufferedConn{c, r}, cfg).Handshake()
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func TestUpgrade(t *testing.T) {
	for proto, d := range servers {
		t.Run(proto, func(t *testing.T) {
			addr := serve(t, d)
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			if err := Upgrade(context.Background(), conn, proto, "chat.test"); err != nil {
				t.Fatal(err)
			}
			tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test certificate
			if err := tc.Handshake(); err != nil {
				t.Fatalf("TLS after STARTTLS: %v", err)
			}
		})
	}
}

func TestNotOffered(t *testing.T) {
	addr := serve(t, func(c net.Conn, r *bufio.Reader) bool {
		_, _ = io.WriteString(c, "220 ready\r\n")
		if expectLine(r, "EHLO [127.0.0.1]") {
			_, _ = io.WriteString(c, "250-mail.test\r\n250 8BITMIME\r\n")
		}
		return false
	})
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := Upgrade(context.Background(), conn, "smtp", "mail.test"); !errors.Is(err, ErrNotOffered) {
		t.Errorf("got %v", err)
	}
}

func TestRateLimited(t *testing.T) {
	addr := serve(t, func(c net.Conn, r *bufio.Reader) bool {
		_, _ = io.WriteString(c, "220 ready\r\n")
		if expectLine(r, "EHLO [127.0.0.1]") {
			_, _ = io.WriteString(c, "250-mail.test\r\n250 STARTTLS\r\n")
		}
		if expectLine(r, "STARTTLS") {
			_, _ = io.WriteString(c, "454 4.7.0 Error: too many new TLS sessions from unknown[192.0.2.1]\r\n")
		}
		return false
	})
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := Upgrade(context.Background(), conn, "smtp", "mail.test"); !errors.Is(err, ErrRateLimited) {
		t.Errorf("got %v", err)
	}
}

// mysqlGreeting is a MySQL 8 handshake packet, with CLIENT_SSL in its
// capabilities or not.
func mysqlGreeting(ssl bool) []byte {
	body := append([]byte{10}, "8.4.13\x00"...)
	body = append(body, 1, 0, 0, 0)    // connection ID
	body = append(body, "abcdefgh"...) // salt, part 1
	body = append(body, 0)             // filler
	caps := uint16(0xffff)             // the lower capabilities, CLIENT_SSL (0x0800) among them
	if !ssl {
		caps &^= 0x0800
	}
	body = binary.LittleEndian.AppendUint16(body, caps)
	body = append(body, 0xff, 0x02, 0x00, 0xff, 0xdf, 21)
	body = append(body, make([]byte, 10)...)
	body = append(body, "ijklmnopqrst\x00caching_sha2_password\x00"...)
	head := binary.LittleEndian.AppendUint32(nil, uint32(len(body))) //nolint:gosec // a short test packet
	head[3] = 0                                                      // sequence 0
	return append(head, body...)
}

// TestNotOfferedBinary: MySQL without CLIENT_SSL, and RDP answering with
// standard RDP security only.
func TestNotOfferedBinary(t *testing.T) {
	for proto, d := range map[string]dialogue{
		"mysql": func(c net.Conn, _ *bufio.Reader) bool { _, _ = c.Write(mysqlGreeting(false)); return false },
		"rdp": func(c net.Conn, r *bufio.Reader) bool {
			_, _ = io.ReadFull(r, make([]byte, 19))
			// RDP_NEG_FAILURE: SSL_NOT_ALLOWED_BY_SERVER.
			_, _ = c.Write([]byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x03, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00})
			return false
		},
	} {
		addr := serve(t, d)
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		if err := Upgrade(context.Background(), conn, proto, "db.test"); !errors.Is(err, ErrNotOffered) {
			t.Errorf("%s: got %v", proto, err)
		}
		_ = conn.Close()
	}
}
