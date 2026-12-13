package mailheader

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"

	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/inbox"
)

// mailLab is an in-memory IMAP server with the mailbox scan@example.com:
// every message the test apps send lands in it, as in a catch-all.
func mailLab(t *testing.T) (*imapmemserver.User, int) {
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

type literal struct {
	*bytes.Reader
	n int64
}

func (l literal) Size() int64 { return l.n }

func token() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// mailer is how a contact form writes its email.
type mailer func(email, name, subject, message string) (headers string, ok bool)

var (
	// rawMail writes the fields into headers as given, as PHP's mail()
	// with a From header built from them does.
	rawMail mailer = func(email, name, subject, message string) (string, bool) {
		return "From: " + name + " <" + email + ">\r\nTo: owner@shop.example\r\nSubject: " + subject + "\r\n", true
	}
	// replyTo writes only the address, into Reply-To.
	replyTo mailer = func(email, _, _, _ string) (string, bool) {
		return "From: site@shop.example\r\nTo: owner@shop.example\r\nReply-To: " + email + "\r\nSubject: Contact form\r\n", true
	}
	// lfOnly writes headers, but turns CRLF into a space first (a filter
	// that forgot the bare LF), and the mail system turns LF into CRLF.
	lfOnly mailer = func(email, _, _, _ string) (string, bool) {
		email = strings.ReplaceAll(email, "\r\n", " ")
		return strings.ReplaceAll("From: site@shop.example\r\nTo: owner@shop.example\r\nReply-To: "+email+"\r\nSubject: Contact form\r\n", "\r\n", "\n"), true
	}
	// stripped takes line breaks out, and sends the visitor a copy (To
	// their address, as given otherwise).
	stripped mailer = func(email, name, subject, _ string) (string, bool) {
		clean := func(s string) string { return strings.NewReplacer("\r", " ", "\n", " ").Replace(s) }
		return "From: site@shop.example\r\nTo: " + clean(email) + "\r\nCc: owner@shop.example\r\nReply-To: " + clean(name) + " <" + clean(email) +
			">\r\nSubject: " + clean(subject) + "\r\n", true
	}
	// refuses rejects line breaks.
	refuses mailer = func(email, name, subject, _ string) (string, bool) {
		if strings.ContainsAny(email+name+subject, "\r\n") {
			return "", false
		}
		return "From: site@shop.example\r\nTo: owner@shop.example\r\nSubject: " + subject + "\r\n", true
	}
)

// contactApp is a contact form (a per-visit CSRF token tied to a cookie)
// whose email goes into box as m writes it; json posts it by script.
func contactApp(t *testing.T, box *imapmemserver.User, m mailer, asJSON bool) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	tokens := map[string]string{}
	send := func(w http.ResponseWriter, r *http.Request, email, name, subject, message, tok string) {
		c, err := r.Cookie("visit")
		mu.Lock()
		good := err == nil && tokens[c.Value] == tok && tok != ""
		mu.Unlock()
		if !good {
			http.Error(w, "bad token", http.StatusForbidden)
			return
		}
		headers, ok := m(email, name, subject, message)
		if !ok {
			http.Error(w, "invalid input", http.StatusBadRequest)
			return
		}
		raw := headers + "Date: " + time.Now().Format(time.RFC1123Z) + "\r\nContent-Type: text/plain\r\n\r\n" + message + "\r\n"
		if _, err := box.Append("INBOX", literal{bytes.NewReader([]byte(raw)), int64(len(raw))}, &imap.AppendOptions{}); err != nil {
			t.Error(err)
		}
		fmt.Fprint(w, "<html><body><p>Thanks, we'll be in touch.</p></body></html>")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /contact", func(w http.ResponseWriter, _ *http.Request) {
		visit, tok := token(), token()
		mu.Lock()
		tokens[visit] = tok
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "visit", Value: visit, Path: "/"}) //nolint:gosec // a test app
		form := `<form method="post" action="/contact"><input type="hidden" name="csrf" value="` + tok + `">` +
			`<label>Your name <input name="name"></label><label>Email <input type="email" name="email" required></label>` +
			`<label>Subject <input name="subject"></label><label>Message <textarea name="message"></textarea></label><button>Send</button></form>`
		if asJSON {
			form = `<form id="c"><input type="hidden" name="csrf" value="` + tok + `"><label>Your name <input name="name"></label>` +
				`<label>Email <input type="email" name="email" required></label><label>Message <textarea name="message"></textarea></label><button>Send</button></form>` +
				`<script>document.getElementById('c').addEventListener('submit', async e => { e.preventDefault(); const f = e.target;
  await fetch('/api/contact', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({csrf: f.csrf.value, contact: {name: f.name.value, email: f.email.value, message: f.message.value}})}); });</script>`
		}
		fmt.Fprint(w, "<html><head><title>Contact us</title></head><body><h1>Contact us</h1>"+form+"</body></html>")
	})
	mux.HandleFunc("POST /contact", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f := r.PostForm
		send(w, r, f.Get("email"), f.Get("name"), f.Get("subject"), f.Get("message"), f.Get("csrf"))
	})
	mux.HandleFunc("POST /api/contact", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			CSRF    string `json:"csrf"`
			Contact struct{ Name, Email, Message string }
		}
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		send(w, r, body.Contact.Email, body.Contact.Name, "Contact", body.Contact.Message, body.CSRF)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func scan(t *testing.T, m mailer, asJSON bool, pool *browser.Pool) map[string]string {
	t.Helper()
	box, port := mailLab(t)
	srv := contactApp(t, box, m, asJSON)
	cfg := &authcfg.Inbox{Address: "scan@example.com", Wait: 6 * time.Second,
		IMAP: &authcfg.MailServer{Host: "127.0.0.1", Port: port, User: "scan@example.com", Password: authcfg.NewSecret("inbox-pass-1"), TLS: authcfg.MailTLSNone}}
	in, err := inbox.New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(in.Close)
	page, _ := url.Parse(srv.URL + "/contact")
	resp, err := http.Get(page.String()) //nolint:noctx // a test
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_, forms := htmlx.Parse(page, body)
	var seeded []facts.Form
	for _, f := range forms {
		seeded = append(seeded, facts.Form{Page: page, Form: f})
	}
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{Browsers: pool, Inbox: in},
		enginetest.Seed{Forms: seeded}, Check{})
	got := map[string]string{}
	for _, f := range enginetest.Find(rep, rule) {
		got[f.Key] = f.Evidence.Data["writes"] + " " + f.Evidence.Data["line_break"]
	}
	return got
}

func TestEmailHeaderInjection(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	pool := browser.NewPool(browser.Config{})
	t.Cleanup(pool.Close)
	if !pool.Available() {
		t.Skip("no browser")
	}
	for _, tt := range []struct {
		name   string
		m      mailer
		asJSON bool
		want   map[string]string
	}{
		{"every field into headers", rawMail, false, map[string]string{"email": "address CRLF, LF", "name": "name CRLF", "subject": "subject CRLF"}},
		{"the address into Reply-To", replyTo, false, map[string]string{"email": "address CRLF, LF"}},
		{"a bare LF", lfOnly, false, map[string]string{"email": "address LF"}},
		{"by script, as JSON", rawMail, true, map[string]string{"email": "address CRLF, LF", "name": "name CRLF"}},
		{"line breaks taken out", stripped, false, map[string]string{}},
		{"line breaks refused", refuses, false, map[string]string{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			// A browser of its own: the apps share a host (127.0.0.1), so
			// they'd share its cookies in one browser.
			pool := browser.NewPool(browser.Config{})
			t.Cleanup(pool.Close)
			got := scan(t, tt.m, tt.asJSON, pool)
			if fmt.Sprint(got) != fmt.Sprint(tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// Forms that don't send email aren't candidates.
func TestCandidates(t *testing.T) {
	t.Parallel()
	page, _ := url.Parse("http://shop.example/")
	html := `<form method="post" action="/login"><input name="email" type="email"><input name="password" type="password"><button>Sign in</button></form>
<form action="/search"><input name="q"><input name="email" type="email"><button>Go</button></form>
<form method="post" action="/subscribe"><input name="email" type="email"><button>Subscribe</button></form>
<form method="post" action="/contact"><input name="email" type="email"><textarea name="message"></textarea><button>Send</button></form>`
	_, forms := htmlx.Parse(page, []byte(html))
	kb := engine.NewKB()
	for _, f := range forms {
		engine.Append(kb, facts.Forms, facts.Form{Page: page, Form: f})
	}
	var got []string
	for _, c := range candidates(&engine.Env{KB: kb}) {
		got = append(got, c.f.Form.Action.Path)
	}
	if !slices.Equal(got, []string{"/contact"}) {
		t.Errorf("candidates %v", got)
	}
}
