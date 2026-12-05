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
