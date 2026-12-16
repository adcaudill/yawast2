package starttls

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"strings"
	"time"
)

// InjectionResult is the outcome of the STARTTLS command injection probe.
type InjectionResult struct {
	Vulnerable bool
	Command    string // the command sent after STARTTLS, in the same write
	Reply      string // what answered it over TLS
	// Discarded says how a server that isn't vulnerable dealt with the
	// command, when the handshake showed it: read as the start of the TLS
	// handshake (and refused with an alert, as Dovecot does), or answered
	// in plain text before TLS.
	Discarded string
}

// ErrInjectionHandshake reports a TLS handshake that failed after the
// injection probe's STARTTLS for a reason that doesn't show what became
// of the command.
var ErrInjectionHandshake = errors.New("the TLS handshake after STARTTLS failed")

// firstBytes records the first bytes read through a connection.
type firstBytes struct {
	net.Conn
	head []byte
}

func (f *firstBytes) Read(p []byte) (int, error) {
	n, err := f.Conn.Read(p)
	if len(f.head) < 8 {
		f.head = append(f.head, p[:min(n, 8-len(f.head))]...)
	}
	return n, err
}

// injectionWait is how long the probe waits, after the TLS handshake, for
// an answer to a command it never sent over TLS.
const injectionWait = 3 * time.Second

// Injectable reports whether Injection supports proto.
func Injectable(proto string) bool {
	switch proto {
	case "smtp", "lmtp", "imap", "pop3", "ftp", "nntp", "sieve":
		return true
	}
	return false
}

// Injection tests for STARTTLS command injection (CVE-2011-0411 and its
// kin): it sends a harmless command (NOOP, or NNTP's DATE) in the same
// write as STARTTLS, then completes the TLS handshake and listens. A server
// that buffered the command and runs it after the handshake answers it
// over TLS, before the client has sent anything there; a correct one
// discards it and says nothing. A man in the middle could use the flaw to
// run commands in the victim's encrypted session (taking a message or
// credentials). conn must be newly connected; host is the server's name.
func Injection(ctx context.Context, conn net.Conn, proto, host string) (*InjectionResult, error) {
	cmd, answered := injectionCommand(proto)
	if cmd == "" {
		return nil, errors.New("STARTTLS injection: unsupported protocol " + proto)
	}
	res := &InjectionResult{Command: strings.TrimSpace(cmd)}
	if err := negotiate(ctx, conn, proto, host, cmd); err != nil {
		return nil, err
	}
	// The certificate isn't judged here, only whether the server speaks
	// first over the new channel; and every suite Go has is offered, RSA
	// key exchange included, since the servers with this flaw are old
	// (Postfix 2.7 has neither ECDHE nor a DH group Go would accept).
	cfg := &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10} //nolint:gosec // only the server's behavior after the handshake is observed
	for _, cs := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		cfg.CipherSuites = append(cfg.CipherSuites, cs.ID)
	}
	rec := &firstBytes{Conn: conn}
	tc := tls.Client(rec, cfg)
	hctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		switch {
		case len(rec.head) > 0 && rec.head[0] == 21: // an alert record: the command was read as TLS
			res.Discarded = "read as the start of the TLS handshake, and refused"
			return res, nil
		case len(rec.head) > 0 && isText(rec.head):
			res.Discarded = "answered in plain text, before TLS"
			return res, nil
		}
		return nil, ErrInjectionHandshake
	}
	_ = tc.SetReadDeadline(time.Now().Add(injectionWait))
	r := bufio.NewReader(tc)
	for {
		line, err := r.ReadString('\n')
		if line = strings.TrimRight(line, "\r\n"); line != "" && answered(line) {
			res.Vulnerable, res.Reply = true, line
			return res, nil
		}
		if err != nil {
			return res, nil // nothing (a timeout) or a close: the command wasn't run
		}
	}
}

// isText reports whether b looks like a line-based protocol's reply.
func isText(b []byte) bool {
	for _, c := range b {
		if c != '\r' && c != '\n' && (c < 0x20 || c > 0x7e) {
			return false
		}
	}
	return true
}

// injectionCommand returns proto's harmless command and how to recognize
// its answer. SMTP, LMTP, POP3, FTP, and NNTP servers send nothing after
// the handshake until the client speaks, so any line answers; IMAP's is
// tagged, and ManageSieve, which repeats its capabilities after TLS, is
// told a random tag to echo.
func injectionCommand(proto string) (string, func(string) bool) {
	anyLine := func(string) bool { return true }
	switch proto {
	case "smtp", "lmtp", "pop3", "ftp":
		return "NOOP\r\n", anyLine
	case "nntp":
		return "DATE\r\n", anyLine
	case "imap":
		return "y1 NOOP\r\n", func(l string) bool { return strings.HasPrefix(l, "y1 ") }
	case "sieve":
		b := make([]byte, 6)
		_, _ = rand.Read(b)
		tag := "yawast-" + hex.EncodeToString(b)
		return `NOOP "` + tag + "\"\r\n", func(l string) bool { return strings.Contains(l, tag) }
	}
	return "", nil
}
