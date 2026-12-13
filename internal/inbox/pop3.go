package inbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/auth"
)

// pop3Backend reads a mailbox over POP3 (RFC 1939, STLS from RFC 2595).
// A POP3 session sees the mailbox as it was when it began, so each check
// is a session of its own; messages are told apart by UIDL, and never
// deleted.
type pop3Backend struct {
	s *auth.MailServer
}

// pop3Timeout bounds a POP3 session.
const pop3Timeout = 30 * time.Second

// maxPOP3Message bounds a message read.
const maxPOP3Message = 4 << 20

type pop3Conn struct {
	c net.Conn
	r *bufio.Reader
}

func (b *pop3Backend) dial(ctx context.Context) (*pop3Conn, error) {
	mode := b.s.TLS
	if mode == "" {
		mode = auth.MailTLSImplicit
	}
	port := b.s.Port
	if port == 0 {
		port = 110
		if mode == auth.MailTLSImplicit {
			port = 995
		}
	}
	addr := net.JoinHostPort(b.s.Host, strconv.Itoa(port))
	cfg := &tls.Config{ServerName: b.s.Host, InsecureSkipVerify: b.s.Insecure, MinVersion: tls.VersionTLS12} //nolint:gosec // insecure only when the operator says so (a lab's own certificate)
	d := &net.Dialer{Timeout: pop3Timeout}
	var nc net.Conn
	var err error
	if mode == auth.MailTLSImplicit {
		nc, err = (&tls.Dialer{NetDialer: d, Config: cfg}).DialContext(ctx, "tcp", addr)
	} else {
		nc, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, fmt.Errorf("connecting to %s: %w", addr, err)
	}
	_ = nc.SetDeadline(time.Now().Add(pop3Timeout))
	pc := &pop3Conn{c: nc, r: bufio.NewReader(nc)}
	if err := pc.status(); err != nil {
		_ = nc.Close()
		return nil, fmt.Errorf("%s's greeting: %w", addr, err)
	}
	if mode == auth.MailTLSStartTLS {
		if err := pc.cmd("STLS"); err != nil {
			_ = nc.Close()
			return nil, fmt.Errorf("%s refused STLS: %w", addr, err)
		}
		tc := tls.Client(nc, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = nc.Close()
			return nil, fmt.Errorf("TLS with %s: %w", addr, err)
		}
		_ = tc.SetDeadline(time.Now().Add(pop3Timeout))
		pc = &pop3Conn{c: tc, r: bufio.NewReader(tc)}
	}
	if err := pc.cmd("USER " + b.s.User); err != nil {
		pc.close()
		return nil, fmt.Errorf("signing in to %s as %s: %w", addr, b.s.User, err)
	}
	if err := pc.cmd("PASS " + b.s.Password.Value()); err != nil {
		pc.close()
		return nil, fmt.Errorf("signing in to %s as %s: %w", addr, b.s.User, err)
	}
	return pc, nil
}

// status reads a one-line reply: "+OK ..." or "-ERR ..." (the error).
func (p *pop3Conn) status() error {
	line, err := p.r.ReadString('\n')
	if err != nil {
		return err
	}
	line = strings.TrimRight(line, "\r\n")
	if strings.HasPrefix(line, "+OK") {
		return nil
	}
	return errors.New(strings.TrimSpace(strings.TrimPrefix(line, "-ERR")))
}

func (p *pop3Conn) cmd(line string) error {
	if _, err := p.c.Write([]byte(line + "\r\n")); err != nil {
		return err
	}
	return p.status()
}

// multi reads a multi-line reply's body, dot-unstuffed, up to limit bytes.
func (p *pop3Conn) multi(limit int) ([]byte, error) {
	var out bytes.Buffer
	for {
		line, err := p.r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "." {
			return out.Bytes(), nil
		}
		if strings.HasPrefix(trimmed, "..") {
			trimmed = trimmed[1:]
		}
		if out.Len() < limit {
			out.WriteString(trimmed)
			out.WriteString("\r\n")
		}
	}
}

func (p *pop3Conn) close() {
	_ = p.cmd("QUIT")
	_ = p.c.Close()
}

// uidl returns the messages' numbers and unique IDs, in order.
func (p *pop3Conn) uidl() ([]string, map[string]int, error) {
	if err := p.cmd("UIDL"); err != nil {
		return nil, nil, fmt.Errorf("UIDL: %w", err)
	}
	body, err := p.multi(maxPOP3Message)
	if err != nil {
		return nil, nil, err
	}
	var order []string
	num := map[string]int{}
	for _, line := range strings.Split(strings.TrimSpace(string(body)), "\r\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		n, err := strconv.Atoi(f[0])
		if err != nil {
			continue
		}
		order = append(order, f[1])
		num[f[1]] = n
	}
	return order, num, nil
}

func (b *pop3Backend) mark(ctx context.Context) (any, error) {
	p, err := b.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer p.close()
	order, _, err := p.uidl()
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, id := range order {
		seen[id] = true
	}
	return seen, nil
}

func (b *pop3Backend) since(ctx context.Context, m any) ([][]byte, error) {
	seen, _ := m.(map[string]bool)
	p, err := b.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer p.close()
	order, num, err := p.uidl()
	if err != nil {
		return nil, err
	}
	var out [][]byte
	for _, id := range order {
		if seen[id] {
			continue
		}
		if err := p.cmd("RETR " + strconv.Itoa(num[id])); err != nil {
			continue // deleted meanwhile
		}
		body, err := p.multi(maxPOP3Message)
		if err != nil {
			return out, err
		}
		out = append(out, body)
	}
	return out, nil
}

func (b *pop3Backend) close() {}
