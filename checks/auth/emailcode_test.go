package auth_test

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"

	"github.com/adcaudill/yawast2/checks/auth"
	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/sqli"
	"github.com/adcaudill/yawast2/checks/recon"
	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inbox"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// mailLab is an in-memory IMAP server with the mailbox scan@example.com.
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

// emailCodeApp signs in with a password, then emails a code to the
// account's address (into box) and asks for it; send false sends nothing.
// The code has digits digits.
func emailCodeApp(t *testing.T, box *imapmemserver.User, send bool, digits int) *httptest.Server {
	t.Helper()
	return emailCodeAppLimit(t, box, send, digits, 0)
}

// emailCodeOpts are how a site treats the codes it emails; the zero value
// ties each to its sign-in, voids it when used or replaced, and takes any
// number of wrong ones.
type emailCodeOpts struct {
	limit        int  // wrong codes that void a sign-in's code, and send the browser back to sign in
	accountLimit int  // wrong codes that lock the account
	reusable     bool // a used code signs in again
	perAccount   bool // any code emailed for the account signs in
	keepOld      bool // "send another" leaves the code before it good
	leak         bool // the prompt's page holds the code
	late         bool // wrong codes are counted a moment after they're checked
	noCode       bool // a code step without the field signs in
}

// emailCodeAppLimit is emailCodeApp that, with limit, voids a sign-in's
// code after limit wrong ones and sends the browser back to sign in.
func emailCodeAppLimit(t *testing.T, box *imapmemserver.User, send bool, digits, limit int) *httptest.Server {
	t.Helper()
	return emailCodeAppWith(t, box, send, digits, emailCodeOpts{limit: limit})
}

func emailCodeAppWith(t *testing.T, box *imapmemserver.User, send bool, digits int, o emailCodeOpts) *httptest.Server {
	t.Helper()
	s := &sessions{ids: map[string]bool{}}
	var mu sync.Mutex
	pending := map[string]string{}    // pre-session → code
	wrong := map[string]int{}         // pre-session → wrong codes
	replaced := map[string][]string{} // pre-session → codes "send another" replaced
	used := map[string]bool{}
	accountWrong := 0
	signedIn := func(r *http.Request) bool {
		c, err := r.Cookie("sid")
		return err == nil && s.valid(c.Value)
	}
	page := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><body>"+body+"</body></html>")
	}
	loginForm := `<h1>Sign in</h1><form method="post" action="/login"><input name="email" type="email"><input name="password" type="password"><button>Sign in</button></form>`
	codeForm := `<h1>Check your email</h1><form method="post" action="/login/code"><label for="c">Code from the email</label><input id="c" name="code" autocomplete="one-time-code"><button>Verify</button></form><form method="post" action="/login/resend"><button>Send another code</button></form>`
	newCode := func() string {
		lo := int64(math.Pow10(digits - 1))
		n, _ := rand.Int(rand.Reader, big.NewInt(9*lo))
		return fmt.Sprint(lo + n.Int64())
	}
	email := func(code string) {
		if send {
			msg := "From: Lab <no-reply@lab.example>\r\nTo: scan+alice@example.com\r\nSubject: Your sign-in code\r\n" +
				"Date: " + time.Now().Format(time.RFC1123Z) + "\r\nContent-Type: text/plain\r\n\r\n" +
				"Someone signed in to your account. Your code is " + code + ".\r\nIt expires in 10 minutes.\r\n"
			if _, err := box.Append("INBOX", literal{bytes.NewReader([]byte(msg)), int64(len(msg))}, &imap.AppendOptions{}); err != nil {
				t.Error(err)
			}
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) { page(w, `<a href="/login">Sign in</a>`) })
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) { page(w, loginForm) })
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("email") != "scan+alice@example.com" || r.FormValue("password") != "correct horse" {
			page(w, loginForm)
			return
		}
		if o.accountLimit > 0 {
			mu.Lock()
			locked := accountWrong >= o.accountLimit
			mu.Unlock()
			if locked {
				page(w, "<p>Your account is locked.</p>"+loginForm)
				return
			}
		}
		code := newCode()
		pre := sessionID()
		mu.Lock()
		pending[pre] = code
		mu.Unlock()
		email(code)
		http.SetCookie(w, &http.Cookie{Name: "pre", Value: pre, Path: "/", HttpOnly: true}) //nolint:gosec // a test app
		http.Redirect(w, r, "/login/code", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /login/code", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("pre"); err == nil && o.leak {
			mu.Lock()
			defer mu.Unlock()
			page(w, codeForm+`<script>window.debug = {"code": "`+pending[c.Value]+`"}</script>`)
			return
		}
		page(w, codeForm)
	})
	mux.HandleFunc("POST /login/resend", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("pre"); err == nil {
			code := newCode()
			mu.Lock()
			replaced[c.Value] = append(replaced[c.Value], pending[c.Value])
			pending[c.Value] = code
			mu.Unlock()
			email(code)
		}
		http.Redirect(w, r, "/login/code", http.StatusSeeOther)
	})
	mux.HandleFunc("POST /login/code", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("pre")
		mu.Lock()
		code := strings.TrimSpace(r.FormValue("code"))
		live := err == nil && pending[c.Value] != ""
		ok := live && pending[c.Value] == code
		if live && !ok {
			ok = (o.reusable && used[code]) || (o.keepOld && slices.Contains(replaced[c.Value], code)) || (o.noCode && !r.PostForm.Has("code"))
			for _, x := range pending {
				ok = ok || (o.perAccount && x == code)
			}
		}
		voided := false
		if o.late && live && !ok {
			mu.Unlock()
			time.Sleep(500 * time.Millisecond)
			mu.Lock()
		}
		switch {
		case ok:
			delete(pending, c.Value)
			used[code] = true
			accountWrong = 0
		case o.accountLimit > 0 && live:
			if accountWrong++; accountWrong >= o.accountLimit {
				clear(pending)
				voided = true
			}
		case o.late && !live:
			voided = true
		case err == nil:
			wrong[c.Value]++
			if o.limit > 0 && wrong[c.Value] >= o.limit {
				delete(pending, c.Value)
				voided = !o.late // told on the next
			}
		}
		mu.Unlock()
		if voided {
			page(w, "<p>Too many wrong codes. Sign in again.</p>"+loginForm)
			return
		}
		if !ok {
			page(w, "<p>That code didn't work.</p>"+codeForm)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: s.issue(), Path: "/", HttpOnly: true}) //nolint:gosec // a test app
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /account", func(w http.ResponseWriter, r *http.Request) {
		if !signedIn(r) {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		page(w, `<h1>Account</h1><a href="/account/orders?id=7">Order 7</a>`)
	})
	mux.HandleFunc("GET /account/orders", func(w http.ResponseWriter, r *http.Request) {
		if !signedIn(r) {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		if strings.Count(r.URL.Query().Get("id"), "'")%2 == 1 {
			fmt.Fprint(w, "<p>"+sqlError+"</p>")
			return
		}
		fmt.Fprint(w, "<p>Order details</p>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func emailCodeScan(t *testing.T, target string, port int, wait time.Duration) *finding.Report {
	t.Helper()
	cfg := &authcfg.Inbox{Address: "scan@example.com", Wait: wait,
		IMAP: &authcfg.MailServer{Host: "127.0.0.1", Port: port, User: "scan@example.com", Password: authcfg.NewSecret("inbox-pass-1"), TLS: authcfg.MailTLSNone}}
	in, err := inbox.New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(in.Close)
	acct := authcfg.FormLogin("scan+alice@example.com", "correct horse", "")
	rep := enginetest.RunWith(t, target, engine.Safe, engine.Settings{Browsers: passkeyPool(t), Auth: authcfg.Accounts(acct), Inbox: in},
		recon.Root{}, auth.Login{}, discovery.Crawl{MaxPages: 20}, sqli.Check{})
	return rep
}

// A code the site emails after the password is read from the inbox and
// entered; what's behind the sign-in is tested.
func TestLoginEmailCode(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	box, port := mailLab(t)
	srv := emailCodeApp(t, box, true, 6)
	rep := emailCodeScan(t, srv.URL+"/", port, 20*time.Second)
	s := enginetest.Observations(rep, "auth.session")
	if len(s) != 1 || s[0].Data["second_factor"] != "email code" {
		t.Fatalf("session: %+v\nnotes: %s", s, notes(rep))
	}
	if len(enginetest.Find(rep, "inject.sqli")) != 1 {
		t.Fatalf("findings: %v\nnotes: %s", enginetest.RuleIDs(rep), notes(rep))
	}
	if len(enginetest.Find(rep, "auth.email-factor")) != 1 {
		t.Errorf("email as the second factor not reported: %v", enginetest.RuleIDs(rep))
	}
	if len(enginetest.Find(rep, "auth.mfa.weak-code")) != 0 {
		t.Errorf("a six-digit code reported as short")
	}
}

// A four-digit emailed code is short (ASVS V6.5.4: 20 bits).
func TestLoginEmailCodeShort(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	box, port := mailLab(t)
	srv := emailCodeApp(t, box, true, 4)
	rep := emailCodeScan(t, srv.URL+"/", port, 20*time.Second)
	f := enginetest.Find(rep, "auth.mfa.weak-code")
	if len(f) != 1 || f[0].Evidence.Data["bits"] != "13.3" || f[0].Evidence.Data["kind"] != "emailed sign-in" {
		t.Fatalf("findings: %v %+v\nnotes: %s", enginetest.RuleIDs(rep), f, notes(rep))
	}
}

// No email arrives: the sign-in fails, saying so.
func TestLoginEmailCodeNoMail(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	box, port := mailLab(t)
	srv := emailCodeApp(t, box, false, 6)
	rep := emailCodeScan(t, srv.URL+"/", port, 3*time.Second)
	if len(enginetest.Observations(rep, "auth.session")) != 0 || !strings.Contains(notes(rep), "no email with a code reached scan+alice@example.com") {
		t.Fatalf("notes: %s", notes(rep))
	}
}

// Wrong codes at one emailed-code prompt: a site that never stops taking
// them is reported; one that voids the code after five isn't.
func TestEmailCodeLimit(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	for _, c := range []struct {
		name  string
		limit int
		want  int
		note  string
	}{{"unlimited", 0, 1, ""}, {"voided after five", 5, 0, "the site stopped asking for one"}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			box, port := mailLab(t)
			srv := emailCodeAppLimit(t, box, true, 6, c.limit)
			cfg := &authcfg.Inbox{Address: "scan@example.com", Wait: 10 * time.Second,
				IMAP: &authcfg.MailServer{Host: "127.0.0.1", Port: port, User: "scan@example.com", Password: authcfg.NewSecret("inbox-pass-1"), TLS: authcfg.MailTLSNone}}
			in, err := inbox.New(cfg, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(in.Close)
			acct := authcfg.FormLogin("scan+alice@example.com", "correct horse", "")
			acct.Registered = true
			rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{Browsers: passkeyPool(t), Auth: authcfg.Accounts(acct), Inbox: in},
				recon.Root{}, auth.Login{}, auth.EmailCode{})
			fs := enginetest.Find(rep, "auth.email-code.no-limit")
			if len(fs) != c.want {
				t.Fatalf("findings %d, want %d\nnotes: %s", len(fs), c.want, notes(rep))
			}
			if c.want == 1 && fs[0].Evidence.Data["wrong_codes"] != "10" {
				t.Errorf("%+v", fs[0].Evidence.Data)
			}
			if c.note != "" && !strings.Contains(notes(rep), c.note) {
				t.Errorf("notes: %s", notes(rep))
			}
		})
	}
}

// emailCodeRules are the emailed code's rules.
var emailCodeRules = []string{"auth.email-code.no-limit", "auth.email-code.reusable", "auth.email-code.not-bound",
	"auth.email-code.superseded", "auth.email-code.in-response", "auth.mfa.code-not-checked", "auth.mfa.limit-bypass",
	"auth.mfa.other-way-in"}

// Each flaw of emailed codes, on a site sound otherwise: which locks the
// account after eight wrong ones.
func TestEmailCodeFlaws(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	for _, c := range []struct {
		name string
		o    emailCodeOpts
		want []string
	}{
		{"sound", emailCodeOpts{accountLimit: 8}, nil},
		{"used codes, and a replaced one", emailCodeOpts{accountLimit: 8, reusable: true, keepOld: true},
			[]string{"auth.email-code.reusable ", "auth.email-code.superseded "}},
		{"any code of the account's, shown in the page", emailCodeOpts{accountLimit: 8, perAccount: true, leak: true},
			[]string{"auth.email-code.in-response ", "auth.email-code.not-bound "}},
		{"no code", emailCodeOpts{accountLimit: 8, noCode: true}, []string{"auth.mfa.code-not-checked changed"}},
		{"a limit for each sign-in", emailCodeOpts{limit: 3}, []string{"auth.mfa.limit-bypass new sign-in"}},
		{"a limit counted late", emailCodeOpts{limit: 3, late: true}, []string{"auth.mfa.limit-bypass together"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			box, port := mailLab(t)
			srv := emailCodeAppWith(t, box, true, 6, c.o)
			cfg := &authcfg.Inbox{Address: "scan@example.com", Wait: 10 * time.Second,
				IMAP: &authcfg.MailServer{Host: "127.0.0.1", Port: port, User: "scan@example.com", Password: authcfg.NewSecret("inbox-pass-1"), TLS: authcfg.MailTLSNone}}
			in, err := inbox.New(cfg, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(in.Close)
			acct := authcfg.FormLogin("scan+alice@example.com", "correct horse", "")
			acct.Registered = true
			rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{Browsers: passkeyPool(t), Auth: authcfg.Accounts(acct), Inbox: in},
				recon.Root{}, auth.Login{}, auth.MFABypass{}, auth.EmailCode{})
			var got []string
			for _, r := range append(slices.Clone(emailCodeRules), "auth.totp.bypass") {
				for _, f := range enginetest.Find(rep, r) {
					got = append(got, r+" "+f.Key)
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, c.want) {
				t.Errorf("findings %q\nwant %q\nnotes: %s", got, c.want, notes(rep))
			}
		})
	}
}
