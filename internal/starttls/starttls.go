// Package starttls upgrades plaintext connections to TLS for protocols that
// negotiate it in-band: SMTP, LMTP, IMAP, POP3, FTP (AUTH TLS), NNTP,
// ManageSieve, LDAP, XMPP, PostgreSQL, MySQL, and RDP. Upgrade performs the protocol's exchange up to the point
// where the client starts its TLS handshake; the caller then speaks TLS on
// the same connection.
package starttls

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Protocols lists the supported protocols, with their default ports.
var Protocols = map[string]string{
	"smtp":        "25",
	"imap":        "143",
	"pop3":        "110",
	"ftp":         "21",
	"ldap":        "389",
	"xmpp":        "5222",
	"xmpp-server": "5269",
	"postgres":    "5432",
	"lmtp":        "24",
	"nntp":        "119",
	"sieve":       "4190",
	"mysql":       "3306",
	"rdp":         "3389",
	"mssql":       "1433",
}

// Names returns the protocol names, sorted.
func Names() []string {
	return []string{"ftp", "imap", "ldap", "lmtp", "mssql", "mysql", "nntp", "pop3", "postgres", "rdp", "sieve", "smtp", "xmpp", "xmpp-server"}
}

// ErrNotOffered reports a server that does not offer STARTTLS.
var ErrNotOffered = errors.New("the server does not offer STARTTLS")

// ErrRateLimited reports a server that refused the connection or the
// upgrade because the client opened too many (SMTP 421, or 4xx "too many",
// as Postfix's smtpd_client_new_tls_session_rate_limit answers).
var ErrRateLimited = errors.New("the server is limiting new connections or TLS sessions")

// clientName is the name the client gives itself (SMTP EHLO).
const clientName = "localhost"

// Upgrade performs proto's STARTTLS exchange on conn. host is the server's
// name (XMPP needs it). On success, the next bytes on conn are the
// client's TLS handshake.
func Upgrade(ctx context.Context, conn net.Conn, proto, host string) error {
	if proto == "mssql" {
		return errors.New("mssql STARTTLS: use UpgradeConn, which frames the TLS handshake")
	}
	return negotiate(ctx, conn, proto, host, "")
}

// UpgradeConn is Upgrade, returning the connection to run TLS over: conn
// itself, or for MS-SQL one that carries the handshake in TDS packets.
func UpgradeConn(ctx context.Context, conn net.Conn, proto, host string) (net.Conn, error) {
	if err := negotiate(ctx, conn, proto, host, ""); err != nil {
		return nil, err
	}
	if proto == "mssql" {
		return newTDSConn(conn), nil
	}
	return conn, nil
}

// negotiate is Upgrade, with extra sent right after the STARTTLS command,
// in the same write, for the line-based protocols (Injection's probe).
func negotiate(ctx context.Context, conn net.Conn, proto, host, extra string) error {
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	}
	defer func() { _ = conn.SetDeadline(time.Time{}) }()
	// Reads are unbuffered beyond each reply: after the server agrees, the
	// rest of the stream is TLS, which must not be consumed here.
	r := &lineReader{conn: conn}
	var err error
	switch proto {
	case "smtp":
		err = smtp(conn, r, "EHLO", extra)
	case "lmtp":
		err = smtp(conn, r, "LHLO", extra)
	case "nntp":
		err = nntp(conn, r, extra)
	case "sieve":
		err = sieve(conn, r, extra)
	case "mysql":
		err = mysql(conn)
	case "rdp":
		err = rdp(conn)
	case "mssql":
		err = mssql(conn)
	case "imap":
		err = imap(conn, r, extra)
	case "pop3":
		err = pop3(conn, r, extra)
	case "ftp":
		err = ftp(conn, r, extra)
	case "ldap":
		err = ldap(conn)
	case "xmpp":
		err = xmpp(conn, host, "jabber:client")
	case "xmpp-server":
		err = xmpp(conn, host, "jabber:server")
	case "postgres":
		err = postgres(conn)
	default:
		return fmt.Errorf("unknown STARTTLS protocol %q", proto)
	}
	if err != nil {
		return fmt.Errorf("%s STARTTLS: %w", proto, err)
	}
	return nil
}

// AppData returns a harmless command for proto, sent after a handshake by
// probes that need the server to answer (see tlsprobe.Prober.AppData).
func AppData(proto string) []byte {
	switch proto {
	case "smtp":
		return []byte("EHLO " + clientName + "\r\n")
	case "imap":
		return []byte("a2 CAPABILITY\r\n")
	case "pop3":
		return []byte("CAPA\r\n")
	case "ftp":
		return []byte("FEAT\r\n")
	case "lmtp":
		return []byte("LHLO " + clientName + "\r\n")
	case "nntp":
		return []byte("CAPABILITIES\r\n")
	case "sieve":
		return []byte("CAPABILITY\r\n")
	}
	return nil
}

// heloName is the SMTP client's name: an address literal of the
// connection's local address (RFC 5321 §4.1.3), which servers that reject
// names not fully qualified (Postfix's reject_non_fqdn_helo_hostname)
// accept.
func heloName(conn net.Conn) string {
	addr, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return clientName
	}
	if ip4 := addr.IP.To4(); ip4 != nil {
		return "[" + ip4.String() + "]"
	}
	return "[IPv6:" + addr.IP.String() + "]"
}

// lineReader reads CRLF-terminated lines one byte at a time, so nothing
// after the server's last reply is consumed.
type lineReader struct{ conn net.Conn }

func (l *lineReader) line() (string, error) {
	var b []byte
	one := make([]byte, 1)
	for len(b) < 4096 {
		if _, err := io.ReadFull(l.conn, one); err != nil {
			return "", err
		}
		if one[0] == '\n' {
			return strings.TrimRight(string(b), "\r"), nil
		}
		b = append(b, one[0])
	}
	return "", errors.New("reply line too long")
}

// reply reads a numeric reply (SMTP, FTP), following continuation lines
// ("250-..."), and returns its code and lines.
func (l *lineReader) reply() (string, []string, error) {
	var lines []string
	for {
		line, err := l.line()
		if err != nil {
			return "", lines, err
		}
		lines = append(lines, line)
		if len(line) < 4 || line[3] != '-' {
			if len(line) < 3 {
				return "", lines, fmt.Errorf("unexpected reply %q", line)
			}
			return line[:3], lines, nil
		}
	}
}

func send(conn net.Conn, s string) error {
	_, err := io.WriteString(conn, s)
	return err
}

func expect(code, want string, lines []string) error {
	text := strings.ToLower(strings.Join(lines, " "))
	if code != want && (code == "421" || (strings.HasPrefix(code, "4") && (strings.Contains(text, "too many") || strings.Contains(text, "rate")))) {
		return fmt.Errorf("%w: %s", ErrRateLimited, strings.Join(lines, " / "))
	}
	if code != want {
		return fmt.Errorf("unexpected reply %q", strings.Join(lines, " / "))
	}
	return nil
}

// smtp is SMTP's exchange, and LMTP's (RFC 2033), which greets with LHLO.
func smtp(conn net.Conn, r *lineReader, hello, extra string) error {
	code, lines, err := r.reply()
	if err != nil {
		return err
	}
	if err := expect(code, "220", lines); err != nil {
		return err
	}
	if err := send(conn, hello+" "+heloName(conn)+"\r\n"); err != nil {
		return err
	}
	code, lines, err = r.reply()
	if err != nil {
		return err
	}
	if err := expect(code, "250", lines); err != nil {
		return err
	}
	offered := false
	for _, l := range lines {
		if len(l) > 4 && strings.EqualFold(strings.Fields(l[4:] + " x")[0], "STARTTLS") {
			offered = true
		}
	}
	if !offered {
		return ErrNotOffered
	}
	if err := send(conn, "STARTTLS\r\n"+extra); err != nil {
		return err
	}
	code, lines, err = r.reply()
	if err != nil {
		return err
	}
	return expect(code, "220", lines)
}

func ftp(conn net.Conn, r *lineReader, extra string) error {
	code, lines, err := r.reply()
	if err != nil {
		return err
	}
	if err := expect(code, "220", lines); err != nil {
		return err
	}
	if err := send(conn, "AUTH TLS\r\n"+extra); err != nil {
		return err
	}
	code, lines, err = r.reply()
	if err != nil {
		return err
	}
	if code == "500" || code == "502" || code == "504" || code == "534" {
		return ErrNotOffered
	}
	return expect(code, "234", lines)
}

func imap(conn net.Conn, r *lineReader, extra string) error {
	greeting, err := r.line()
	if err != nil {
		return err
	}
	if !strings.HasPrefix(greeting, "* OK") {
		return fmt.Errorf("unexpected greeting %q", greeting)
	}
	if err := send(conn, "a1 STARTTLS\r\n"+extra); err != nil {
		return err
	}
	for {
		line, err := r.line()
		if err != nil {
			return err
		}
		switch {
		case strings.HasPrefix(line, "a1 OK"):
			return nil
		case strings.HasPrefix(line, "a1 "):
			return ErrNotOffered
		}
	}
}

func pop3(conn net.Conn, r *lineReader, extra string) error {
	greeting, err := r.line()
	if err != nil {
		return err
	}
	if !strings.HasPrefix(greeting, "+OK") {
		return fmt.Errorf("unexpected greeting %q", greeting)
	}
	if err := send(conn, "STLS\r\n"+extra); err != nil {
		return err
	}
	line, err := r.line()
	if err != nil {
		return err
	}
	if !strings.HasPrefix(line, "+OK") {
		return ErrNotOffered
	}
	return nil
}

// ldapStartTLS is an LDAPv3 ExtendedRequest (message ID 1) for the StartTLS
// OID 1.3.6.1.4.1.1466.20037 (RFC 4511 §4.14).
var ldapStartTLS = append([]byte{0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16}, "1.3.6.1.4.1.1466.20037"...)

func ldap(conn net.Conn) error {
	if _, err := conn.Write(ldapStartTLS); err != nil {
		return err
	}
	// The ExtendedResponse: SEQUENCE { messageID, [APPLICATION 24] {
	// resultCode ENUMERATED, ... } }.
	msg, err := readBER(conn)
	if err != nil {
		return err
	}
	i := bytes.Index(msg, []byte{0x78})
	if i < 0 {
		return fmt.Errorf("unexpected response % x", msg)
	}
	rest := msg[i+1:]
	// Skip the length (short or long form), then expect ENUMERATED.
	if len(rest) > 0 && rest[0]&0x80 != 0 {
		rest = rest[1+int(rest[0]&0x7f):]
	} else if len(rest) > 0 {
		rest = rest[1:]
	}
	if len(rest) < 3 || rest[0] != 0x0a || rest[1] != 1 {
		return fmt.Errorf("unexpected response % x", msg)
	}
	if rest[2] != 0 {
		return ErrNotOffered
	}
	return nil
}

// readBER reads one BER-encoded element (a tag, a length, and contents).
func readBER(conn net.Conn) ([]byte, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		return nil, err
	}
	n := int(head[1])
	out := head
	if head[1]&0x80 != 0 {
		k := int(head[1] & 0x7f)
		if k == 0 || k > 3 {
			return nil, errors.New("unsupported BER length")
		}
		lb := make([]byte, k)
		if _, err := io.ReadFull(conn, lb); err != nil {
			return nil, err
		}
		out = append(out, lb...)
		n = 0
		for _, b := range lb {
			n = n<<8 | int(b)
		}
	}
	if n > 1<<16 {
		return nil, errors.New("LDAP response too long")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, err
	}
	return append(out, body...), nil
}

func xmpp(conn net.Conn, host, ns string) error {
	header := fmt.Sprintf("<?xml version='1.0'?><stream:stream xmlns='%s' xmlns:stream='http://etherx.jabber.org/streams' to='%s' version='1.0'>", ns, host)
	if err := send(conn, header); err != nil {
		return err
	}
	features, err := readUntil(conn, "</stream:features>")
	if err != nil {
		return err
	}
	if !strings.Contains(features, "urn:ietf:params:xml:ns:xmpp-tls") {
		return ErrNotOffered
	}
	if err := send(conn, "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"); err != nil {
		return err
	}
	reply, err := readUntil(conn, ">")
	if err != nil {
		return err
	}
	if !strings.Contains(reply, "<proceed") {
		return fmt.Errorf("unexpected reply %q", reply)
	}
	return nil
}

// readUntil reads byte by byte until the stream contains marker.
func readUntil(conn net.Conn, marker string) (string, error) {
	var b []byte
	one := make([]byte, 1) // one byte at a time: never read into the TLS stream
	for len(b) < 1<<16 {
		if _, err := io.ReadFull(conn, one); err != nil {
			return string(b), err
		}
		b = append(b, one[0])
		if bytes.HasSuffix(b, []byte(marker)) {
			return string(b), nil
		}
	}
	return string(b), errors.New("XMPP response too long")
}

// postgresSSLRequest is PostgreSQL's SSLRequest message.
var postgresSSLRequest = []byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}

func postgres(conn net.Conn) error {
	if _, err := conn.Write(postgresSSLRequest); err != nil {
		return err
	}
	b := make([]byte, 1)
	if _, err := io.ReadFull(conn, b); err != nil {
		return err
	}
	switch b[0] {
	case 'S':
		return nil
	case 'N':
		return ErrNotOffered
	}
	return fmt.Errorf("unexpected response %q", b)
}

// nntp is NNTP's STARTTLS (RFC 4642): a 200 or 201 greeting, then 382.
func nntp(conn net.Conn, r *lineReader, extra string) error {
	code, lines, err := r.reply()
	if err != nil {
		return err
	}
	if code != "200" && code != "201" {
		return fmt.Errorf("unexpected greeting %q", strings.Join(lines, " / "))
	}
	if err := send(conn, "STARTTLS\r\n"+extra); err != nil {
		return err
	}
	code, lines, err = r.reply()
	if err != nil {
		return err
	}
	if code == "500" || code == "502" || code == "580" {
		return ErrNotOffered
	}
	return expect(code, "382", lines)
}

// sieve is ManageSieve's STARTTLS (RFC 5804): the capabilities, ending in
// OK, then OK.
func sieve(conn net.Conn, r *lineReader, extra string) error {
	offered := false
	for {
		line, err := r.line()
		if err != nil {
			return err
		}
		if strings.EqualFold(strings.TrimSpace(line), `"STARTTLS"`) {
			offered = true
		}
		if strings.HasPrefix(line, "OK") {
			break
		}
		if strings.HasPrefix(line, "NO") || strings.HasPrefix(line, "BYE") {
			return fmt.Errorf("unexpected greeting %q", line)
		}
	}
	if !offered {
		return ErrNotOffered
	}
	if err := send(conn, "STARTTLS\r\n"+extra); err != nil {
		return err
	}
	line, err := r.line()
	if err != nil {
		return err
	}
	if !strings.HasPrefix(line, "OK") {
		return fmt.Errorf("unexpected reply %q", line)
	}
	return nil
}

// mysql reads the server's handshake (protocol 10) and answers with an
// SSLRequest (the capability flags with CLIENT_SSL, and nothing else),
// after which the client starts TLS.
func mysql(conn net.Conn) error {
	var h [4]byte
	if _, err := io.ReadFull(conn, h[:]); err != nil {
		return err
	}
	n := int(h[0]) | int(h[1])<<8 | int(h[2])<<16
	if n < 1 || n > 1<<16 {
		return errors.New("unexpected MySQL packet")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(conn, body); err != nil {
		return err
	}
	if body[0] != 10 {
		return fmt.Errorf("unexpected MySQL handshake (%#x)", body[0])
	}
	// The lower capability flags follow the version string, the connection
	// ID (4), and the first salt part (8) and its filler (1).
	end := bytes.IndexByte(body[1:], 0)
	if end < 0 || 1+end+1+13+2 > len(body) {
		return errors.New("short MySQL handshake")
	}
	caps := uint32(body[1+end+1+13]) | uint32(body[1+end+1+14])<<8
	const clientSSL, clientProtocol41, clientSecure = 0x800, 0x200, 0x8000
	if caps&clientSSL == 0 {
		return ErrNotOffered
	}
	flags := uint32(clientSSL | clientProtocol41 | clientSecure)
	req := make([]byte, 4+32)
	req[0], req[3] = 32, 1 // length 32, sequence 1
	binary.LittleEndian.PutUint32(req[4:], flags)
	req[8], req[9], req[10], req[11] = 0, 0, 0, 1 // max packet 16 MiB
	req[12] = 33                                  // utf8_general_ci
	_, err := conn.Write(req)
	return err
}

// rdp sends an X.224 Connection Request asking for TLS (PROTOCOL_SSL and
// PROTOCOL_HYBRID, MS-RDPBCGR 2.2.1.1); a Connection Confirm that selects
// either means the client starts TLS next.
func rdp(conn net.Conn) error {
	req := []byte{
		0x03, 0x00, 0x00, 0x13, // TPKT, length 19
		0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, // X.224 Connection Request
		0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00, // RDP_NEG_REQ: TLS and CredSSP
	}
	if _, err := conn.Write(req); err != nil {
		return err
	}
	var h [4]byte
	if _, err := io.ReadFull(conn, h[:]); err != nil {
		return err
	}
	n := int(h[2])<<8 | int(h[3])
	if h[0] != 3 || n < 11 || n > 512 {
		return errors.New("unexpected RDP response")
	}
	body := make([]byte, n-4)
	if _, err := io.ReadFull(conn, body); err != nil {
		return err
	}
	// X.224 Connection Confirm (0xd0), then RDP_NEG_RSP (2) or
	// RDP_NEG_FAILURE (3).
	if len(body) < 7+8 || body[1] != 0xd0 {
		return ErrNotOffered // standard RDP security only
	}
	neg := body[7:]
	switch neg[0] {
	case 2:
		if proto := uint32(neg[4]) | uint32(neg[5])<<8; proto&0x3 != 0 {
			return nil
		}
		return ErrNotOffered
	case 3:
		return ErrNotOffered
	}
	return errors.New("unexpected RDP negotiation response")
}
