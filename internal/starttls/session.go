package starttls

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"
)

// SMTP is an SMTP client session, for checks that inspect a server: its
// greeting, extensions, and responses to commands.
type SMTP struct {
	conn net.Conn
	r    *lineReader
	// Greeting is the server's greeting (the text of its 220 reply).
	Greeting string
}

// Reply is a server reply.
type Reply struct {
	Code  string
	Lines []string // without the code
}

// Text returns the reply's lines joined.
func (r Reply) Text() string { return strings.Join(r.Lines, " ") }

// RateLimited reports whether the reply refuses the client for its rate of
// connections (421, or a 4xx mentioning a limit).
func (r Reply) RateLimited() bool {
	t := strings.ToLower(r.Text())
	return r.Code == "421" || (strings.HasPrefix(r.Code, "4") && (strings.Contains(t, "too many") || strings.Contains(t, "rate")))
}

// NewSMTP starts a session on conn, reading the greeting. A greeting other
// than 220 is returned as an error that includes the reply.
func NewSMTP(conn net.Conn) (*SMTP, Reply, error) {
	s := &SMTP{conn: conn, r: &lineReader{conn: conn}}
	rep, err := s.read()
	if err != nil {
		return nil, rep, err
	}
	if rep.Code != "220" {
		if rep.RateLimited() {
			return nil, rep, fmt.Errorf("%w: %s", ErrRateLimited, rep.Text())
		}
		return nil, rep, fmt.Errorf("the server refused the session: %s %s", rep.Code, rep.Text())
	}
	s.Greeting = rep.Text()
	return s, rep, nil
}

func (s *SMTP) read() (Reply, error) {
	_ = s.conn.SetDeadline(time.Now().Add(30 * time.Second))
	code, lines, err := s.r.reply()
	out := Reply{Code: code}
	for _, l := range lines {
		if len(l) > 4 {
			out.Lines = append(out.Lines, l[4:])
		} else {
			out.Lines = append(out.Lines, "")
		}
	}
	return out, err
}

// Cmd sends a command (without CRLF) and reads the reply.
func (s *SMTP) Cmd(cmd string) (Reply, error) {
	_ = s.conn.SetDeadline(time.Now().Add(30 * time.Second))
	if err := send(s.conn, cmd+"\r\n"); err != nil {
		return Reply{}, err
	}
	return s.read()
}

// Ehlo sends EHLO with an address literal of the client's address, and
// returns the extensions offered (uppercased keywords with their
// parameters, such as "AUTH PLAIN LOGIN").
func (s *SMTP) Ehlo() (Reply, []string, error) {
	rep, err := s.Cmd("EHLO " + heloName(s.conn))
	if err != nil || rep.Code != "250" {
		return rep, nil, err
	}
	var ext []string
	for _, l := range rep.Lines[min(1, len(rep.Lines)):] {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		f[0] = strings.ToUpper(f[0])
		ext = append(ext, strings.Join(f, " "))
	}
	return rep, ext, nil
}

// StartTLS upgrades the session to TLS with cfg, returning the connection
// state. After it, send EHLO again.
func (s *SMTP) StartTLS(ctx context.Context, cfg *tls.Config) (*tls.ConnectionState, Reply, error) {
	rep, err := s.Cmd("STARTTLS")
	if err != nil {
		return nil, rep, err
	}
	if rep.Code != "220" {
		return nil, rep, fmt.Errorf("STARTTLS refused: %s %s", rep.Code, rep.Text())
	}
	tc := tls.Client(s.conn, cfg)
	hctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		return nil, rep, err
	}
	s.conn = tc
	s.r = &lineReader{conn: tc}
	st := tc.ConnectionState()
	return &st, rep, nil
}

// Close ends the session politely (QUIT) and closes the connection.
func (s *SMTP) Close() {
	_ = s.conn.SetDeadline(time.Now().Add(5 * time.Second))
	_ = send(s.conn, "QUIT\r\n")
	_, _ = s.read()
	_ = s.conn.Close()
}

// Extension returns the named extension's parameters, and whether it is
// offered.
func Extension(ext []string, name string) (string, bool) {
	for _, e := range ext {
		k, v, _ := strings.Cut(e, " ")
		if strings.EqualFold(k, name) {
			return v, true
		}
	}
	return "", false
}

// Inspection is what a mail client endpoint offers before TLS.
type Inspection struct {
	Greeting string
	// Capabilities are the uppercased capabilities (IMAP CAPABILITY, POP3
	// CAPA, SMTP EHLO keywords with parameters) offered before TLS.
	Capabilities []string
	// PlaintextLogin is set when the server would accept a password before
	// TLS: IMAP without LOGINDISABLED, POP3 USER or SASL, SMTP AUTH.
	PlaintextLogin bool
	// Upgraded is set when STARTTLS was offered and accepted: the next bytes
	// on the connection are the client's TLS handshake.
	Upgraded bool
}

// Inspect reads a mail client endpoint's greeting and capabilities (proto is
// smtp, imap, or pop3), then, if STARTTLS is offered, requests it.
func Inspect(ctx context.Context, conn net.Conn, proto string) (*Inspection, error) {
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	}
	defer func() { _ = conn.SetDeadline(time.Time{}) }()
	r := &lineReader{conn: conn}
	switch proto {
	case "smtp":
		return inspectSMTP(conn, r)
	case "imap":
		return inspectIMAP(conn, r)
	case "pop3":
		return inspectPOP3(conn, r)
	}
	return nil, fmt.Errorf("cannot inspect %q", proto)
}

func inspectSMTP(conn net.Conn, r *lineReader) (*Inspection, error) {
	code, lines, err := r.reply()
	if err != nil {
		return nil, err
	}
	if err := expect(code, "220", lines); err != nil {
		return nil, err
	}
	in := &Inspection{Greeting: strings.Join(lines, " ")}
	if err := send(conn, "EHLO "+heloName(conn)+"\r\n"); err != nil {
		return nil, err
	}
	code, lines, err = r.reply()
	if err != nil {
		return nil, err
	}
	if code != "250" {
		return in, fmt.Errorf("EHLO refused: %s", strings.Join(lines, " / "))
	}
	for _, l := range lines[1:] {
		if len(l) > 4 {
			f := strings.Fields(l[4:])
			if len(f) > 0 {
				f[0] = strings.ToUpper(f[0])
				in.Capabilities = append(in.Capabilities, strings.Join(f, " "))
			}
		}
	}
	_, in.PlaintextLogin = Extension(in.Capabilities, "AUTH")
	if _, ok := Extension(in.Capabilities, "STARTTLS"); !ok {
		return in, nil
	}
	if err := send(conn, "STARTTLS\r\n"); err != nil {
		return in, err
	}
	code, _, err = r.reply()
	in.Upgraded = err == nil && code == "220"
	return in, err
}

func inspectIMAP(conn net.Conn, r *lineReader) (*Inspection, error) {
	greeting, err := r.line()
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(greeting, "* OK") {
		return nil, fmt.Errorf("unexpected greeting %q", greeting)
	}
	in := &Inspection{Greeting: greeting}
	if err := send(conn, "a1 CAPABILITY\r\n"); err != nil {
		return nil, err
	}
	for {
		line, err := r.line()
		if err != nil {
			return in, err
		}
		if rest, ok := strings.CutPrefix(line, "* CAPABILITY "); ok {
			for _, c := range strings.Fields(rest) {
				in.Capabilities = append(in.Capabilities, strings.ToUpper(c))
			}
		}
		if strings.HasPrefix(line, "a1 ") {
			break
		}
	}
	in.PlaintextLogin = !hasCap(in.Capabilities, "LOGINDISABLED")
	if !hasCap(in.Capabilities, "STARTTLS") {
		return in, nil
	}
	if err := send(conn, "a2 STARTTLS\r\n"); err != nil {
		return in, err
	}
	for {
		line, err := r.line()
		if err != nil {
			return in, err
		}
		if strings.HasPrefix(line, "a2 ") {
			in.Upgraded = strings.HasPrefix(line, "a2 OK")
			return in, nil
		}
	}
}

func inspectPOP3(conn net.Conn, r *lineReader) (*Inspection, error) {
	greeting, err := r.line()
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(greeting, "+OK") {
		return nil, fmt.Errorf("unexpected greeting %q", greeting)
	}
	in := &Inspection{Greeting: greeting}
	if err := send(conn, "CAPA\r\n"); err != nil {
		return nil, err
	}
	line, err := r.line()
	if err != nil {
		return in, err
	}
	if strings.HasPrefix(line, "+OK") {
		for {
			l, err := r.line()
			if err != nil {
				return in, err
			}
			if l == "." {
				break
			}
			in.Capabilities = append(in.Capabilities, strings.ToUpper(strings.TrimSpace(l)))
		}
	}
	in.PlaintextLogin = hasCap(in.Capabilities, "USER") || hasCap(in.Capabilities, "SASL")
	if !hasCap(in.Capabilities, "STLS") {
		return in, nil
	}
	if err := send(conn, "STLS\r\n"); err != nil {
		return in, err
	}
	line, err = r.line()
	in.Upgraded = err == nil && strings.HasPrefix(line, "+OK")
	return in, err
}

// hasCap reports whether caps has name (as a word, or name followed by
// parameters or "=").
func hasCap(caps []string, name string) bool {
	for _, c := range caps {
		if c == name || strings.HasPrefix(c, name+" ") || strings.HasPrefix(c, name+"=") {
			return true
		}
	}
	return false
}
