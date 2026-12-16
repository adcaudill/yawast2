package starttls

import (
	"bytes"
	"context"
	"net"
	"strconv"
	"strings"
	"time"
)

// directTLSPorts are ports where TLS starts at once (HTTPS, SMTPS, LDAPS,
// IMAPS, POP3S, and others): Detect isn't needed there.
var directTLSPorts = map[string]bool{"443": true, "465": true, "563": true, "636": true, "853": true, "989": true,
	"990": true, "992": true, "993": true, "994": true, "995": true, "3269": true, "5061": true, "5223": true,
	"6697": true, "8443": true}

// portProtocols are the protocols whose default port says what a server
// there speaks, the client-first ones included (they send nothing until
// the client does), with SMTP submission.
func portProtocol(port string) string {
	if port == "587" {
		return "smtp"
	}
	for proto, p := range Protocols {
		if p == port {
			return proto
		}
	}
	return ""
}

// clientFirst are the protocols whose servers wait for the client.
var clientFirst = map[string]bool{"ldap": true, "xmpp": true, "xmpp-server": true, "postgres": true, "rdp": true, "mssql": true}

// NeedsDetect reports whether a target on port, given without --starttls,
// may be a STARTTLS service (Detect is worth running): any port but those
// of direct TLS.
func NeedsDetect(port string) bool { return !directTLSPorts[port] }

// Detect works out the STARTTLS protocol of the server on conn, which is
// newly connected to port: from its greeting (SMTP, LMTP, FTP, POP3, IMAP,
// NNTP, ManageSieve, MySQL; a 220 that names neither SMTP nor LMTP is
// asked EHLO, which LMTP refuses), or, when it waits for the client, from the
// port (LDAP, XMPP, PostgreSQL, RDP, MS-SQL). It returns "" for a server
// that says nothing on a port with no STARTTLS meaning (direct TLS), and
// how it decided. Known STARTTLS ports are waited on longer, since some
// mail servers delay their greeting.
func Detect(ctx context.Context, conn net.Conn, port string) (proto, how string) {
	known := portProtocol(port)
	wait := 2 * time.Second
	if known != "" && !clientFirst[known] {
		wait = 8 * time.Second
	}
	deadline := time.Now().Add(wait)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetReadDeadline(deadline)
	buf := make([]byte, 512)
	n, _ := conn.Read(buf)
	if n == 0 {
		if known != "" {
			return known, "the port (" + port + "), as the server sent no greeting"
		}
		return "", ""
	}
	p := classify(buf[:n], port)
	if p == "smtp" && !bytes.Contains(bytes.ToUpper(buf[:n]), []byte("SMTP")) {
		// A 220 greeting that doesn't say: SMTP takes EHLO, LMTP (Dovecot's
		// says only "ready") rejects it.
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write([]byte("EHLO " + heloName(conn) + "\r\n")); err == nil {
			if code, _, err := (&lineReader{conn: conn}).reply(); err == nil && strings.HasPrefix(code, "5") {
				p = "lmtp"
			}
		}
	}
	if p != "" {
		line := strings.TrimSpace(strings.SplitN(string(buf[:n]), "\n", 2)[0])
		if p == "mysql" {
			line = "a MySQL handshake"
		} else if len(line) > 60 {
			line = line[:60] + "…"
		}
		how := "the greeting (" + strconv.Quote(line) + ")"
		if p == "lmtp" && !strings.Contains(strings.ToUpper(line), "LMTP") {
			how += " and its refusal of EHLO"
		}
		return p, how
	}
	return "", "an unrecognized greeting"
}

// classify names the protocol a server's greeting shows, or "".
func classify(b []byte, port string) string {
	// MySQL: a packet (3-byte length, sequence 0) carrying protocol 10. A
	// text greeting's fourth byte is never 0.
	if len(b) >= 5 && b[3] == 0 && b[4] == 0x0a {
		if n := int(b[0]) | int(b[1])<<8 | int(b[2])<<16; n >= 20 && n < 1024 {
			return "mysql"
		}
	}
	line := strings.ToUpper(string(bytes.SplitN(b, []byte("\n"), 2)[0]))
	switch {
	case strings.HasPrefix(line, "220"):
		switch {
		case strings.Contains(line, "LMTP"):
			return "lmtp"
		case strings.Contains(line, "FTP"):
			return "ftp"
		case strings.Contains(line, "SMTP"):
			return "smtp"
		case port == "21":
			return "ftp"
		case port == "24":
			return "lmtp"
		}
		return "smtp"
	case strings.HasPrefix(line, "+OK"):
		return "pop3"
	case strings.HasPrefix(line, "* OK"), strings.HasPrefix(line, "* PREAUTH"):
		return "imap"
	case strings.HasPrefix(line, "200 "), strings.HasPrefix(line, "201 "):
		return "nntp"
	case strings.HasPrefix(line, `"IMPLEMENTATION"`), strings.HasPrefix(line, `"SASL"`), strings.HasPrefix(line, `"SIEVE"`):
		return "sieve"
	}
	return ""
}
