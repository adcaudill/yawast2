package auth

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

func TestParse(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "bob")
	if err := os.WriteFile(file, []byte("bob-pass\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ALICE_PW", "alice-pass")
	t.Setenv("API_TOKEN", "tok-123")
	c, err := Parse([]byte(`
accounts:
  - name: alice
    form: {user: alice@example.com, password: {env: ALICE_PW}, url: /login}
    headers: {X-Tenant: acme}
    check: {url: /account, logged-in: Sign out, logged-out: "session (has )?expired"}
  - form: {user: bob, password: {file: ` + file + `}}
  - name: api
    bearer: {env: API_TOKEN}
    hosts: [api.example.com, "*.example.net"]
  - name: ops
    basic: {user: ops, password: ""}
  - name: legacy-app
    cookie: "sid=abc123; theme=dark"
`))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.Names(), ","); got != "alice,bob,api,ops,legacy-app" {
		t.Fatalf("names: %s", got)
	}
	alice, bob := c.Primary(), c.Second()
	if alice.Kind() != KindForm || alice.User() != "alice@example.com" || alice.Password() != "alice-pass" || alice.LoginURL() != "/login" {
		t.Fatalf("alice: %+v", alice)
	}
	if !alice.Check.LoggedIn.MatchString("Sign out") || !alice.Check.LoggedOut.MatchString("session has expired") || alice.Check.URL != "/account" {
		t.Fatalf("alice's check: %+v", alice.Check)
	}
	if _, h := alice.Static(); h.Get("X-Tenant") != "acme" {
		t.Fatalf("alice's headers: %v", h)
	}
	if bob.Password() != "bob-pass" || !bob.Browser() {
		t.Fatalf("bob: %q", bob.Password())
	}
	api := c.Find("API")
	if _, h := api.Static(); h.Get("Authorization") != "Bearer tok-123" || api.Kind() != KindStatic || api.Browser() {
		t.Fatalf("api: %v %s", h, api.Kind())
	}
	ops := c.Find("ops")
	if _, h := ops.Static(); h.Get("Authorization") != "Basic b3BzOg==" {
		t.Fatalf("ops: %v", h)
	}
	if cookie, _ := c.Find("legacy-app").Static(); cookie != "sid=abc123; theme=dark" {
		t.Fatalf("cookie: %q", cookie)
	}
	sec := strings.Join(c.Find("legacy-app").Secrets(), "|")
	if !strings.Contains(sec, "abc123") || !strings.Contains(sec, "dark") {
		t.Fatalf("cookie secrets: %s", sec)
	}
	if sec := strings.Join(api.Secrets(), "|"); !strings.Contains(sec, "tok-123") || !strings.Contains(sec, "Bearer tok-123") {
		t.Fatalf("api secrets: %s", sec)
	}
}

func TestParseOAuth2(t *testing.T) {
	t.Setenv("CLIENT_SECRET", "s3cr3t-value")
	c, err := Parse([]byte(`
accounts:
  - name: svc
    oauth2:
      token-url: https://auth.example.com/oauth/token
      client-id: scanner
      client-secret: {env: CLIENT_SECRET}
      scope: read:orders write:orders
      audience: https://api.example.com
      params: {resource: https://api.example.com}
    hosts: [api.example.com]
  - name: svc2
    oauth2: {token-url: "http://localhost:8080/token", client-id: b, client-secret: x, scope: [a, b], client-auth: body}
`))
	if err != nil {
		t.Fatal(err)
	}
	svc := c.Primary()
	if svc.Kind() != KindOAuth2 || svc.Browser() || svc.OAuth2.Scope.String() != "read:orders write:orders" || svc.OAuth2.Params["resource"] == "" {
		t.Fatalf("svc: %+v", svc.OAuth2)
	}
	if c.Second().OAuth2.Scope.String() != "a b" || c.Second().OAuth2.ClientAuth != ClientAuthBody {
		t.Fatalf("svc2: %+v", c.Second().OAuth2)
	}
	if !strings.Contains(strings.Join(svc.Secrets(), "|"), "s3cr3t-value") {
		t.Fatal("client secret not among the secrets")
	}
	if sum := svc.Summarize(); sum.Kind != "oauth2" || sum.Client != "scanner" {
		t.Fatalf("summary: %+v", sum)
	}
}

func TestParseCommand(t *testing.T) {
	c, err := Parse([]byte(`
accounts:
  - name: az
    command: {run: [az, account, get-access-token, --query, accessToken, -o, tsv], every: 10m, timeout: 1m}
  - name: key
    command: {run: [./key.sh], header: x-auth-token}
  - name: raw
    command: {run: [./tok], prefix: "Token "}
`))
	if err != nil {
		t.Fatal(err)
	}
	az, key, raw := c.Find("az").Command, c.Find("key").Command, c.Find("raw").Command
	if az.Every != 10*time.Minute || az.Timeout != time.Minute || az.HeaderName() != "Authorization" || az.HeaderPrefix() != "Bearer " {
		t.Fatalf("az: %+v", az)
	}
	if key.HeaderName() != "X-Auth-Token" || key.HeaderPrefix() != "" || raw.HeaderPrefix() != "Token " {
		t.Fatalf("key %+v raw %+v", key, raw)
	}
	if c.Find("az").Kind() != KindCommand || !c.Find("az").Renewable() || !strings.Contains(strings.Join(c.Find("key").Summarize().Sends, ""), "key.sh in the X-Auth-Token header") {
		t.Fatalf("az: %s %+v", c.Find("az").Kind(), c.Find("key").Summarize())
	}
}

func TestParseChallenge(t *testing.T) {
	c, err := Parse([]byte(`
accounts:
  - name: d
    digest: {user: ops, password: dp}
  - name: n
    ntlm: {user: 'CORP\alice', password: np}
`))
	if err != nil {
		t.Fatal(err)
	}
	d, n := c.Find("d"), c.Find("n")
	if d.Kind() != KindDigest || d.Challenge() != KindDigest || d.User() != "ops" || d.Password() != "dp" || d.Renewable() {
		t.Fatalf("digest: %+v", d)
	}
	if n.Kind() != KindNTLM || n.Challenge() != KindNTLM || n.User() != `CORP\alice` {
		t.Fatalf("ntlm: %q", n.User())
	}
	// Answered by challenge, never sent ahead as a header.
	if _, h := d.Static(); h.Get("Authorization") != "" {
		t.Fatalf("digest sent as a header: %v", h)
	}
	if !strings.Contains(strings.Join(n.Secrets(), "|"), "np") {
		t.Fatal("ntlm password not among the secrets")
	}
}

func TestParseErrors(t *testing.T) {
	for _, tt := range []struct{ doc, want string }{
		{`accounts: [{name: a, from: {user: a, password: b}}]`, "field from not found"},
		{`accounts: [{name: a}]`, "no credentials"},
		{`accounts: [{form: {user: a, password: b}, basic: {user: a, password: b}}]`, "one sign-in method"},
		{`accounts: [{form: {user: a}}]`, "form needs user and password"},
		{`accounts: [{basic: {user: "a:b", password: c}}]`, "without a colon"},
		{`accounts: [{basic: {user: a, password: b}, bearer: t}]`, "each set Authorization"},
		{`accounts: [{bearer: t, headers: {Authorization: x}}]`, "each set Authorization"},
		{`accounts: [{headers: {"bad name": x}}]`, "not a header name"},
		{`accounts: [{headers: {Cookie: x}}]`, "give cookies as cookie"},
		{`accounts: [{bearer: t, hosts: ["https://api.example.com"]}]`, "not a host name"},
		{`accounts: [{name: x, bearer: t}, {name: X, bearer: u}]`, "two accounts have this name"},
		{`accounts: [{name: "a b", bearer: t}]`, "a name holds"},
		{`accounts: [{bearer: {env: YAWAST_TEST_UNSET_VAR}}]`, "YAWAST_TEST_UNSET_VAR is not set"},
		{`accounts: [{bearer: {env: A, file: B}}]`, "a secret is a string"},
		{`accounts: [{bearer: {vault: x}}]`, "not \"vault\""},
		{`accounts: [{bearer: }]`, "no credentials"},
		{`accounts: [{bearer: t, check: {logged-in: "("}}]`, "missing closing )"},
		{`accounts: [{oauth2: {client-id: a, client-secret: b}}]`, "token-url is required"},
		{`accounts: [{oauth2: {token-url: "ftp://x/t", client-id: a, client-secret: b}}]`, "not an http or https URL"},
		{`accounts: [{oauth2: {token-url: "https://x/t", client-secret: b}}]`, "client-id is required"},
		{`accounts: [{oauth2: {token-url: "https://x/t", client-id: a}}]`, "client-secret is required"},
		{`accounts: [{oauth2: {token-url: "https://x/t", client-id: a, client-secret: b, client-auth: jwt}}]`, "client-auth is basic or body"},
		{`accounts: [{oauth2: {token-url: "https://x/t", client-id: a, client-secret: b, params: {scope: x}}}]`, "give scope with its own key"},
		{`accounts: [{oauth2: {token-url: "https://x/t", client-id: a, client-secret: b}, bearer: t}]`, "each set Authorization"},
		{`accounts: [{command: {run: []}}]`, "run is the program"},
		{`accounts: [{digest: {password: x}}]`, "digest needs a user"},
		{`accounts: [{ntlm: {user: "a:b", password: x}}]`, "ntlm needs a user, without a colon"},
		{`accounts: [{digest: {user: a, password: b}, ntlm: {user: a, password: b}}]`, "one sign-in method"},
		{`accounts: [{ntlm: {user: a, password: b}, bearer: t}]`, "each set Authorization"},
		{`accounts: [{command: {run: "get-token --env prod"}}]`, "cannot unmarshal"},
		{`accounts: [{command: {run: [x], every: 2s}}]`, "every is at least 10s"},
		{`accounts: [{command: {run: [x], header: Cookie}}]`, "can't be Cookie"},
		{`accounts: [{command: {run: [x]}, bearer: t}]`, "each set Authorization"},
		{`accounts: [{command: {run: [x], header: X-Key}, headers: {X-Key: y}}]`, "is the command's header"},
		{`accounts: [{oauth2: {token-url: "https://x/t", client-id: a, client-secret: b}, basic: {user: a, password: b}}]`, "one sign-in method"},
	} {
		_, err := Parse([]byte(tt.doc))
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: got %v, want %q", tt.doc, err, tt.want)
		}
	}
}

// A secret never prints: not with fmt's verbs, nor in JSON, YAML, or logs.
func TestSecretRedacted(t *testing.T) {
	const pw = "hunter2-very-secret"
	c := Accounts(FormLogin("alice", pw, ""), &Account{Name: "api", Bearer: ptr(NewSecret(pw)), Headers: map[string]Secret{"X-Key": NewSecret(pw)}})
	var out []string
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		out = append(out, fmt.Sprintf(verb, *c.Accounts[0].Form), fmt.Sprintf(verb, c.Accounts[1].Headers))
	}
	j, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	y, err := yaml.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	slog.New(slog.NewTextHandler(&logged, nil)).Info("account", "password", c.Accounts[0].Form.Password, "account", c.Accounts[0])
	out = append(out, string(j), string(y), logged.String())
	for _, o := range out {
		if strings.Contains(o, pw) {
			t.Fatalf("secret shown: %s", o)
		}
	}
	if !strings.Contains(string(j), redacted) {
		t.Fatalf("json: %s", j)
	}
}

func ptr[T any](v T) *T { return &v }

func TestHosts(t *testing.T) {
	a := &Account{Bearer: ptr(NewSecret("t")), Hosts: []string{"api.example.com", "*.cdn.example.net"}}
	for host, want := range map[string]bool{
		"app.example.com": true, "APP.example.com.": true, "api.example.com": true, "x.cdn.example.net": true,
		"cdn.example.net": false, "evil.com": false, "example.com": false,
	} {
		if got := a.SendsTo("app.example.com", host); got != want {
			t.Errorf("SendsTo(%s) = %v", host, got)
		}
	}
	if a.Lists("app.example.com") || !a.Lists("api.example.com") {
		t.Fatal("Lists counts the target")
	}
}

func TestPick(t *testing.T) {
	c := Accounts(FormLogin("alice", "a", ""), FormLogin("bob", "b", ""), FormLogin("carol", "c", ""))
	p, err := c.Pick([]string{"carol", "Alice"})
	if err != nil || p.Primary().Name != "carol" || p.Second().Name != "alice" {
		t.Fatalf("%v %v", p, err)
	}
	if _, err := c.Pick([]string{"dave"}); err == nil || !strings.Contains(err.Error(), "alice, bob, carol") {
		t.Fatal(err)
	}
	if _, err := c.Pick([]string{"bob", "bob"}); err == nil {
		t.Fatal("named twice")
	}
	var none *Config
	if none.Primary() != nil || !none.Empty() || none.Primary().User() != "" || none.Primary().Password() != "" {
		t.Fatal("nil config")
	}
}

func TestLegacy(t *testing.T) {
	c, err := Legacy(LegacyOptions{User: "alice", Password: "pw", URL: "/login", CheckURL: "/me", LoggedOut: "expired", User2: "bob", Password2: "pw2"})
	if err != nil {
		t.Fatal(err)
	}
	a, b := c.Primary(), c.Second()
	if a.Name != "alice" || a.LoginURL() != "/login" || a.Check.URL != "/me" || a.Check.LoggedOut.String() != "expired" || a.Check.LoggedIn != nil {
		t.Fatalf("alice: %+v", a)
	}
	if b.Name != "bob" || b.Password() != "pw2" || b.LoginURL() != "/login" {
		t.Fatalf("bob: %+v", b)
	}
	if c, err := Legacy(LegacyOptions{}); c != nil || err != nil {
		t.Fatal("no flags")
	}
	for _, tt := range []struct {
		o    LegacyOptions
		want string
	}{
		{LegacyOptions{User: "a"}, "needs --login-password"},
		{LegacyOptions{User2: "b", Password2: "x"}, "--login-user2 needs --login-user"},
		{LegacyOptions{User: "a", Password: "x", User2: "b"}, "needs --login-password2"},
		{LegacyOptions{CheckURL: "/x"}, "need --login-user"},
		{LegacyOptions{URL: "/login"}, "need --login-user"},
		{LegacyOptions{User: "a", Password: "x", LoggedIn: "("}, "--logged-in-match"},
	} {
		if _, err := Legacy(tt.o); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%+v: %v", tt.o, err)
		}
	}
}

func TestPairs(t *testing.T) {
	names := func(ps []Pair) string {
		var out []string
		for _, p := range ps {
			out = append(out, p.Owner.Name+">"+p.Reader.Name)
		}
		return strings.Join(out, " ")
	}
	acct := func(name, role string) *Account { return &Account{Name: name, Role: role} }
	// Without roles: the first account's pages as each other account.
	if got := names(Accounts(acct("admin", ""), acct("alice", ""), acct("bob", "")).Pairs()); got != "admin>alice admin>bob" {
		t.Errorf("no roles: %s", got)
	}
	// With roles: by access, peers both ways, never an administrator as a reader.
	got := names(Accounts(acct("alice", RoleUser), acct("bob", RoleUser), acct("carol", RoleGuest), acct("root", RoleAdmin)).Pairs())
	if got != "alice>bob alice>carol bob>alice bob>carol root>alice root>bob root>carol" {
		t.Errorf("roles: %s", got)
	}
	if Accounts(acct("a", "")).Pairs() != nil {
		t.Error("one account has no pairs")
	}
	if _, err := Parse([]byte(`accounts: [{bearer: t, role: superuser}]`)); err == nil || !strings.Contains(err.Error(), "admin, user, or guest") {
		t.Errorf("unknown role: %v", err)
	}
}

func TestParseInbox(t *testing.T) {
	t.Setenv("INBOX_PW", "mailbox-secret-1")
	c, err := Parse([]byte(`
inbox:
  address: scan@example.com
  imap: {host: mail.example.com, user: scan@example.com, password: {env: INBOX_PW}, tls: starttls}
  wait: 90s
accounts:
  - form: {user: alice@example.com, password: pw}
  - name: bob
    email: bob@mail.example.com
    form: {user: bob, password: pw}
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Inbox.Wait != 90*time.Second || !c.Inbox.PlusAddressing() || c.Inbox.IMAP.TLS != MailTLSStartTLS {
		t.Fatalf("inbox: %+v", c.Inbox)
	}
	if c.Primary().EmailOf() != "alice@example.com" || c.Find("bob").EmailOf() != "bob@mail.example.com" {
		t.Fatalf("emails: %q %q", c.Primary().EmailOf(), c.Find("bob").EmailOf())
	}
	if s := c.Inbox.Secrets(); len(s) != 1 || s[0] != "mailbox-secret-1" {
		t.Fatalf("secrets: %v", s)
	}
	if p, _ := c.Pick([]string{"bob"}); p.Inbox != c.Inbox {
		t.Fatal("Pick drops the inbox")
	}
	for doc, want := range map[string]string{ //nolint:gosec // test configurations, not credentials
		`inbox: {address: a@b.c}`: "give imap, pop3, or oob",
		`inbox: {address: a@b.c, oob: true, imap: {host: h, user: u, password: p}}`:  "give one of",
		`inbox: {oob: true, address: a@b.c}`:                                         "leave address out",
		`inbox: {imap: {host: h, user: u, password: p}}`:                             "give the mailbox's address",
		`inbox: {address: "not an address", imap: {host: h, user: u, password: p}}`:  "not an email address",
		`inbox: {address: a@b.c, pop3: {host: h, user: u}}`:                          "pop3 needs host, user, and password",
		`inbox: {address: a@b.c, imap: {host: h, user: u, password: p, tls: maybe}}`: "implicit, starttls, or none",
	} {
		if _, err := Parse([]byte(doc + "\naccounts: [{bearer: t}]")); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v (want %q)", doc, err, want)
		}
	}
}

func TestParseMagicLink(t *testing.T) {
	c, err := Parse([]byte(`
inbox: {address: scan@example.com, imap: {host: h, user: u, password: p}}
accounts:
  - magic-link: {email: scan+alice@example.com, url: /signin/}
`))
	if err != nil {
		t.Fatal(err)
	}
	a := c.Primary()
	if a.Kind() != KindMagic || !a.Browser() || !a.Renewable() || a.User() != "scan+alice@example.com" ||
		a.EmailOf() != "scan+alice@example.com" || a.LoginURL() != "/signin/" || a.Name != "scan+alice@example.com" {
		t.Fatalf("magic-link account: %s %q %q", a.Kind(), a.EmailOf(), a.LoginURL())
	}
	for doc, want := range map[string]string{ //nolint:gosec // test configurations, not credentials
		`accounts: [{magic-link: {email: a@b.c}}]`:                                                                "magic-link needs an inbox",
		"inbox: {oob: true}\naccounts: [{magic-link: {email: a@b.c}}]":                                            "magic-link needs an inbox",
		"inbox: {address: s@b.c, imap: {host: h, user: u, password: p}}\naccounts: [{magic-link: {email: nope}}]": "not an email address",
	} {
		if _, err := Parse([]byte(doc)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v (want %q)", doc, err, want)
		}
	}
}

func TestParseInvite(t *testing.T) {
	const box = "inbox: {address: scan@example.com, imap: {host: h, user: u, password: p}}\n"
	accounts := func(s string) string { return box + "accounts:\n" + s }
	const admin, bob, carol = "  - {name: root, role: admin, form: {user: root, password: p}}\n",
		"  - {name: bob, form: {user: bob, password: p}}\n", "  - {name: carol, form: {user: carol, password: p}}\n"
	for _, tt := range []struct{ name, doc, by, err string }{
		{"the administrator", accounts(bob+admin) + "register: {invite: true}", "root", ""},
		{"empty settings", accounts(bob+admin) + "register: {invite: {}}", "root", ""},
		{"the one named", accounts(bob+admin) + "register: {invite: {by: bob, url: /team, role: Viewer}}", "bob", ""},
		{"the only one", accounts(bob) + "register: {invite: true}", "bob", ""},
		{"off", accounts(bob+admin) + "register: {invite: false}", "", ""},
		{"nobody to choose", accounts(bob+carol) + "register: {invite: true}", "", "name the account that invites"},
		{"no accounts", box + "register: {invite: true}", "", "name the account that invites"},
		{"a name not given", accounts(bob) + "register: {invite: {by: dave}}", "", `"dave" isn't one of the scan's accounts`},
		{"one without the browser", accounts("  - {name: api, bearer: t}\n") + "register: {invite: {by: api}}", "", "doesn't sign in through the browser"},
		{"a misspelled key", accounts(admin) + "register: {invite: {rol: Viewer}}", "", `unknown key "rol"`},
		{"neither", accounts(admin) + "register: {invite: maybe}", "", "invite: is true"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, err := Parse([]byte(tt.doc))
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("%v (want %q)", err, tt.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tt.by == "" {
				if c.Register.Invite != nil {
					t.Fatal("on")
				}
				return
			}
			// Not one the scan made.
			c.Accounts = append([]*Account{{Name: "registered-1", Role: RoleAdmin, Registered: true, Form: &Form{User: "x"}}}, c.Accounts...)
			if a, err := c.Inviter(); err != nil || a.Name != tt.by {
				t.Fatalf("%v, %v", a, err)
			}
			// Left out of the scan's accounts, it doesn't invite.
			if tt.by == "bob" && c.Find("root") != nil {
				picked, err := c.Pick([]string{"root"})
				if err != nil {
					t.Fatal(err)
				}
				if a, err := picked.Inviter(); err == nil {
					t.Fatalf("%s invites, not chosen for the scan", a.Name)
				}
			}
		})
	}
}

func TestParseRegister(t *testing.T) {
	c, err := Parse([]byte(`
inbox: {address: scan@example.com, imap: {host: h, user: u, password: p}}
register: {count: 2, url: /user/sign_up, fields: {company: Lab}}
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Empty() || c.Register.Accounts() != 2 || c.Primary() != nil {
		t.Fatalf("register: %+v", c.Register)
	}
	c.Add(&Account{Name: "registered-1"})
	if c.Primary().Name != "registered-1" {
		t.Fatal("the first registered account isn't the scan's")
	}
	no := false
	for doc, want := range map[string]string{ //nolint:gosec // test configurations, not credentials
		`register: {}`: "needs an inbox",
		"inbox: {address: s@b.c, imap: {host: h, user: u, password: p}}\nregister: {count: 9}": "count is 1 to 5",
	} {
		if _, err := Parse([]byte(doc)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v (want %q)", doc, err, want)
		}
	}
	plusOff := &Config{Inbox: &Inbox{Address: "s@b.c", Plus: &no, IMAP: &MailServer{Host: "h", User: "u", Password: NewSecret("p")}},
		Register: &Register{Count: 2}}
	if err := plusOff.Validate(); err == nil || !strings.Contains(err.Error(), "plus-addressing") {
		t.Errorf("two accounts without plus-addressing: %v", err)
	}
}
