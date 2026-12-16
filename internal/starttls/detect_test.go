package starttls

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
)

func TestClassify(t *testing.T) {
	t.Parallel()
	mysql := []byte{0x4a, 0, 0, 0, 0x0a, '8', '.', '4'}
	mysql = append(mysql, make([]byte, 70)...)
	for _, c := range []struct {
		greeting, port, want string
	}{
		{"220 mx.example.com ESMTP Postfix\r\n", "25", "smtp"},
		{"220 mail.example.com Microsoft ESMTP MAIL Service ready\r\n", "587", "smtp"},
		{"220 ProFTPD Server (Debian)\r\n", "2121", "ftp"},
		{"220 (vsFTPd 3.0.5)\r\n", "21", "ftp"},
		{"220 host ready\r\n", "21", "ftp"},
		{"220 host LMTP ready\r\n", "24", "lmtp"},
		{"+OK Dovecot ready.\r\n", "110", "pop3"},
		{"* OK [CAPABILITY IMAP4rev1 STARTTLS] Dovecot ready.\r\n", "143", "imap"},
		{"200 news.example.net InterNetNews NNRP server INN 2.7.3 ready\r\n", "119", "nntp"},
		{"\"IMPLEMENTATION\" \"Dovecot Pigeonhole\"\r\n", "4190", "sieve"},
		{string(mysql), "3306", "mysql"},
		{"SSH-2.0-OpenSSH_9.6\r\n", "22", ""},
		{"HTTP/1.1 400 Bad Request\r\n", "8080", ""},
	} {
		if got := classify([]byte(c.greeting), c.port); got != c.want {
			t.Errorf("%q on %s: %q, want %q", strings.TrimSpace(c.greeting)[:min(30, len(strings.TrimSpace(c.greeting)))], c.port, got, c.want)
		}
	}
}

// serveOnce runs f for one connection to a local listener.
func serveOnce(t *testing.T, f func(net.Conn)) net.Conn {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		if c, err := ln.Accept(); err == nil {
			defer func() { _ = c.Close() }()
			f(c)
		}
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestDetect(t *testing.T) {
	t.Parallel()
	silent := func(c net.Conn) { _, _ = io.Copy(io.Discard, c) }
	// A server that waits for the client: known by its port, or not at all.
	if p, how := Detect(context.Background(), serveOnce(t, silent), "3389"); p != "rdp" || !strings.Contains(how, "port") {
		t.Errorf("silent on 3389: %q %q", p, how)
	}
	if p, _ := Detect(context.Background(), serveOnce(t, silent), "9999"); p != "" {
		t.Errorf("silent on 9999: %q (direct TLS expected)", p)
	}
	// A 220 that names no protocol, and refuses EHLO: LMTP.
	lmtp := func(c net.Conn) {
		_, _ = io.WriteString(c, "220 host Dovecot ready.\r\n")
		buf := make([]byte, 128)
		if n, _ := c.Read(buf); strings.HasPrefix(string(buf[:n]), "EHLO") {
			_, _ = io.WriteString(c, "500 5.5.1 Unknown command\r\n")
		}
	}
	if p, how := Detect(context.Background(), serveOnce(t, lmtp), "9471"); p != "lmtp" || !strings.Contains(how, "EHLO") {
		t.Errorf("Dovecot LMTP: %q %q", p, how)
	}
	// The same greeting from a server that takes EHLO: SMTP.
	smtp := func(c net.Conn) {
		_, _ = io.WriteString(c, "220 host ready\r\n")
		buf := make([]byte, 128)
		if n, _ := c.Read(buf); strings.HasPrefix(string(buf[:n]), "EHLO") {
			_, _ = io.WriteString(c, "250-host\r\n250 STARTTLS\r\n")
		}
	}
	if p, _ := Detect(context.Background(), serveOnce(t, smtp), "2525"); p != "smtp" {
		t.Errorf("SMTP with a bare greeting: %q", p)
	}
	if NeedsDetect("443") || NeedsDetect("993") || !NeedsDetect("25") || !NeedsDetect("9999") {
		t.Error("NeedsDetect")
	}
}
