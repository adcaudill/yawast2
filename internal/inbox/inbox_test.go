package inbox_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/inbox"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
)

// email builds a message: multipart/alternative, its text part
// quoted-printable and its HTML part base64, as mail services send them.
func email(to, subject, text, htm string) string {
	b64 := base64Lines
	return "From: Example App <no-reply@app.example.com>\r\n" +
		"To: " + to + "\r\n" +
		"Subject: " + subject + "\r\n" +
		"Date: Sun, 13 Dec 2026 10:00:00 +0000\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/alternative; boundary=\"b1\"\r\n\r\n" +
		"--b1\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" +
		strings.ReplaceAll(text, "=", "=3D") + "\r\n" +
		"--b1\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		b64(htm) + "\r\n--b1--\r\n"
}

func TestParseAndExtract(t *testing.T) {
	raw := email("Alice <alice+yw1@example.com>", "Your sign-in code",
		"Hi Alice,\r\n\r\nYour verification code is 482 913.\r\nIt expires in 10 minutes. Order #20261213 shipped.\r\n",
		`<p>Hi Alice,</p><p><a href="https://app.example.com/verify?token=abc&amp;u=1">Confirm your email</a></p>`+
			`<p><a href="https://app.example.com/unsubscribe">Unsubscribe</a> <a href="https://evil.example.net/x">x</a></p>`)
	m, err := inbox.Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if !m.SentTo("ALICE+yw1@example.com") || m.From != "no-reply@app.example.com" || m.Subject != "Your sign-in code" {
		t.Fatalf("headers: %+v", m)
	}
	if !strings.Contains(m.HTML, "Confirm your email") || !strings.Contains(m.Text, "482 913") {
		t.Fatalf("parts: %q / %q", m.Text, m.HTML)
	}
	if c := m.Code(); c != "482913" {
		t.Errorf("code: %q", c)
	}
	if l := m.Links("app.example.com"); len(l) != 1 || l[0] != "https://app.example.com/verify?token=abc&u=1" {
		t.Errorf("links: %q", l)
	}
}

func TestCode(t *testing.T) {
	for _, tt := range []struct{ subject, body, want string }{
		{"Sign in to Example", "Use this code to sign in: 739204", "739204"},
		{"739204 is your code", "Thanks for using Example.", "739204"},
		{"Welcome", "Your one-time passcode: K7Q2M9", "K7Q2M9"},
		{"Welcome", "Enter 551023 to continue.", "551023"},                 // a lone 6-digit number
		{"Receipt", "Total $1234.56 on 2026-12-13 at 10:45. Ref 2026", ""}, // prices, dates, times, years
		{"Codes", "Your code is 111111. Your other code is 222222.", ""},   // ambiguous
		{"Hello", "Call 555-0100 or visit us in 2026.", ""},                // nothing says it's a code
		{"Verify", "Your verification code:\n\n  204 811\n\nIf it wasn't you, ignore this.", "204811"},
	} {
		m := &inbox.Message{Subject: tt.subject, Text: tt.body}
		if got := m.Code(); got != tt.want {
			t.Errorf("%q / %q: %q, want %q", tt.subject, tt.body, got, tt.want)
		}
	}
	// HTML only: the code in a styled cell.
	m := &inbox.Message{Subject: "Verify it's you", HTML: `<table><tr><td style="font-size:32px"><b>903 117</b></td></tr></table><p>Your code expires soon.</p>`}
	if got := m.Code(); got != "903117" {
		t.Errorf("html: %q", got)
	}
}

// imapLab starts an in-memory IMAP server with user scan@example.com.
func imapLab(t *testing.T) (*imapmemserver.User, int) {
	t.Helper()
	mem := imapmemserver.New()
	user := imapmemserver.NewUser("scan@example.com", "inbox-pass-1")
	if err := user.Create("INBOX", nil); err != nil {
		t.Fatal(err)
	}
	mem.AddUser(user)
	srv := imapserver.New(&imapserver.Options{InsecureAuth: true, Caps: imap.CapSet{imap.CapIMAP4rev1: {}},
		NewSession: func(*imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
			return mem.NewSession(), nil, nil
		}})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return user, ln.Addr().(*net.TCPAddr).Port
}

func appendMail(t *testing.T, u *imapmemserver.User, raw string) {
	t.Helper()
	if _, err := u.Append("INBOX", literal(raw), &imap.AppendOptions{}); err != nil {
		t.Fatal(err)
	}
}

func TestIMAP(t *testing.T) {
	user, port := imapLab(t)
	appendMail(t, user, email("scan@example.com", "Old code", "Your code is 111222", "<p>old</p>"))
	in, err := inbox.New(&auth.Inbox{Address: "scan@example.com", Wait: 5 * time.Second,
		IMAP: &auth.MailServer{Host: "127.0.0.1", Port: port, User: "scan@example.com", Password: auth.NewSecret("inbox-pass-1"), TLS: auth.MailTLSNone}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	ctx := context.Background()
	mark, err := in.Mark(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Mail for someone else, then the account's, arriving while waiting.
	go func() {
		time.Sleep(300 * time.Millisecond)
		appendMail(t, user, email("bob@example.com", "Your code", "Your code is 999000", "<p>bob</p>"))
		appendMail(t, user, email("scan+yw7@example.com", "Your code", "Your code is 482913", "<p>alice</p>"))
	}()
	m, err := in.WaitFor(ctx, mark, "scan+yw7@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if m.Code() != "482913" {
		t.Fatalf("code: %q", m.Code())
	}
	// Read with BODY.PEEK: the owner's mail stays unread.
	c, err := imapclient.DialInsecure("127.0.0.1:"+strconv.Itoa(port), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Login("scan@example.com", "inbox-pass-1").Wait(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Select("INBOX", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	unseen, err := c.UIDSearch(&imap.SearchCriteria{NotFlag: []imap.Flag{imap.FlagSeen}}, nil).Wait()
	if err != nil || len(unseen.AllUIDs()) != 3 {
		t.Fatalf("unread after the scan: %v %v", unseen, err)
	}
	// Nothing new: the wait ends, saying so.
	in2, _ := inbox.New(&auth.Inbox{Address: "scan@example.com", Wait: 2500 * time.Millisecond,
		IMAP: &auth.MailServer{Host: "127.0.0.1", Port: port, User: "scan@example.com", Password: auth.NewSecret("inbox-pass-1"), TLS: auth.MailTLSNone}}, nil)
	defer in2.Close()
	mark2, _ := in2.Mark(ctx)
	if _, err := in2.WaitFor(ctx, mark2, "scan+yw7@example.com"); err == nil || !strings.Contains(err.Error(), "no matching email arrived") {
		t.Fatalf("nothing new: %v", err)
	}
	// A wrong password says so.
	bad, _ := inbox.New(&auth.Inbox{Address: "scan@example.com",
		IMAP: &auth.MailServer{Host: "127.0.0.1", Port: port, User: "scan@example.com", Password: auth.NewSecret("wrong"), TLS: auth.MailTLSNone}}, nil)
	if _, err := bad.Mark(ctx); err == nil || !strings.Contains(err.Error(), "signing in to") {
		t.Fatalf("wrong password: %v", err)
	}
}

// pop3Server is a small POP3 server: USER/PASS, UIDL, RETR, QUIT.
type pop3Server struct {
	mu    sync.Mutex
	msgs  []string
	authd int
}

func (s *pop3Server) add(raw string) {
	s.mu.Lock()
	s.msgs = append(s.msgs, raw)
	s.mu.Unlock()
}

func (s *pop3Server) serve(t *testing.T) int {
	t.Helper()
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
			go s.session(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func (s *pop3Server) session(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	say := func(f string, a ...any) { fmt.Fprintf(c, f+"\r\n", a...) }
	s.mu.Lock()
	snapshot := append([]string(nil), s.msgs...)
	s.mu.Unlock()
	say("+OK lab POP3")
	user := ""
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) == 0 {
			continue
		}
		switch strings.ToUpper(f[0]) {
		case "USER":
			user = f[1]
			say("+OK")
		case "PASS":
			if user != "scan@example.com" || len(f) < 2 || f[1] != "inbox-pass-1" {
				say("-ERR authentication failed")
				continue
			}
			s.mu.Lock()
			s.authd++
			s.mu.Unlock()
			say("+OK")
		case "UIDL":
			say("+OK")
			for i, m := range snapshot {
				say("%d uid-%d-%d", i+1, i+1, len(m))
			}
			say(".")
		case "RETR":
			n, _ := strconv.Atoi(f[1])
			if n < 1 || n > len(snapshot) {
				say("-ERR no such message")
				continue
			}
			say("+OK")
			for _, l := range strings.Split(strings.TrimSuffix(snapshot[n-1], "\r\n"), "\r\n") {
				if strings.HasPrefix(l, ".") {
					l = "." + l // dot-stuffing
				}
				say("%s", l)
			}
			say(".")
		case "QUIT":
			say("+OK bye")
			return
		default:
			say("-ERR unknown")
		}
	}
}

func TestPOP3(t *testing.T) {
	srv := &pop3Server{}
	srv.add(email("scan@example.com", "Old", "Your code is 111222", "<p>old</p>"))
	port := srv.serve(t)
	in, err := inbox.New(&auth.Inbox{Address: "scan@example.com", Wait: 5 * time.Second,
		POP3: &auth.MailServer{Host: "127.0.0.1", Port: port, User: "scan@example.com", Password: auth.NewSecret("inbox-pass-1"), TLS: auth.MailTLSNone}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	mark, err := in.Mark(ctx)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(300 * time.Millisecond)
		// A line that starts with a dot survives dot-stuffing.
		srv.add(email("scan@example.com", "Your code", "Your code is 604215\r\n.signature line", "<p>x</p>"))
	}()
	m, err := in.WaitFor(ctx, mark, "scan@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if m.Code() != "604215" || !strings.Contains(m.Text, "\n.signature line") {
		t.Fatalf("message: %q / %q", m.Code(), m.Text)
	}
	bad, _ := inbox.New(&auth.Inbox{Address: "scan@example.com",
		POP3: &auth.MailServer{Host: "127.0.0.1", Port: port, User: "scan@example.com", Password: auth.NewSecret("wrong"), TLS: auth.MailTLSNone}}, nil)
	if _, err := bad.Mark(ctx); err == nil || !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("wrong password: %v", err)
	}
}

// An interactsh inbox: an address of the scan's own, whose mail the
// server records as an SMTP interaction.
func TestOOB(t *testing.T) {
	srv := oobtest.New()
	defer srv.Close()
	session := srv.Session(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	session.Start(ctx)
	in, err := inbox.New(&auth.Inbox{OOB: true, Wait: 5 * time.Second}, session)
	if err != nil {
		t.Fatal(err)
	}
	addr := in.Address("signup")
	if !strings.HasPrefix(addr, "signup@") || !strings.HasSuffix(addr, "."+oobtest.TestDomain) {
		t.Fatalf("address: %s", addr)
	}
	mark, _ := in.Mark(ctx)
	host := strings.SplitN(addr, "@", 2)[1]
	srv.Hit(host, "smtp", "203.0.113.5:41000", "Received: from mail.app.example.com\r\n"+
		email(addr, "Confirm your account", "Confirm: https://app.example.com/confirm?t=xyz", "<p>hi</p>"))
	m, err := in.WaitFor(ctx, mark, addr)
	if err != nil {
		t.Fatal(err)
	}
	if l := m.Links("app.example.com"); len(l) != 1 || l[0] != "https://app.example.com/confirm?t=xyz" {
		t.Fatalf("links: %q", l)
	}
	if _, err := inbox.New(&auth.Inbox{OOB: true}, nil); err == nil {
		t.Fatal("an oob inbox without --oob")
	}
}

func TestPlusAddress(t *testing.T) {
	no := false
	in, _ := inbox.New(&auth.Inbox{Address: "scan@example.com", IMAP: &auth.MailServer{Host: "x"}}, nil)
	if a := in.Address("t1"); a != "scan+t1@example.com" {
		t.Errorf("plus: %s", a)
	}
	if a := in.Address(""); !strings.HasPrefix(a, "scan+yw") {
		t.Errorf("random tag: %s", a)
	}
	off, _ := inbox.New(&auth.Inbox{Address: "scan@example.com", Plus: &no, IMAP: &auth.MailServer{Host: "x"}}, nil)
	if a := off.Address("t1"); a != "scan@example.com" {
		t.Errorf("no plus: %s", a)
	}
}

// literal is a message as an IMAP literal.
type lit struct {
	*bytes.Reader
	n int64
}

func (l lit) Size() int64 { return l.n }

func literal(s string) imap.LiteralReader { return lit{bytes.NewReader([]byte(s)), int64(len(s))} }

func base64Lines(s string) string {
	enc := base64.StdEncoding.EncodeToString([]byte(s))
	var out strings.Builder
	for len(enc) > 76 {
		out.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	out.WriteString(enc)
	return out.String()
}
