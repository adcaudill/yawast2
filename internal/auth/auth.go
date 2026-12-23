// Package auth describes the accounts a scan signs in as: who each is,
// how it signs in, where its credentials may be sent, and how to tell its
// session is lost. It is configuration only (no requests): the scan's
// sign-in (checks/auth) carries each method out.
//
// Every way of setting up a signed-in scan builds a Config: the --login-*
// flags (Legacy), a configuration file's auth section (Parse), and the
// accounts an MCP server's operator offers its agents (Config.Pick). Checks
// read the accounts from engine.Settings.Auth.
//
// An account has one sign-in method (form, basic), credentials sent as
// they are (bearer, headers, cookie), or both: a form sign-in that also
// needs an API key header. Adding a method is a field on Account, its
// type with Validate, and a signer in checks/auth.
package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/adcaudill/yawast2/internal/totp"
)

// Config is the accounts a scan signs in as. The first is the scan's own
// (the crawl and every check run as it); the second, if any, is the one
// access-control checks try the first's pages as (auth.cross-account).
type Config struct {
	Accounts []*Account `yaml:"accounts" json:"accounts"`
	// Inbox is where the scan reads the target's email (see Inbox).
	Inbox *Inbox `yaml:"inbox,omitempty" json:"inbox,omitempty"`
	// Register has the scan make accounts of its own (see Register).
	Register *Register `yaml:"register,omitempty" json:"register,omitempty"`
	// mu guards Accounts while registration adds to them.
	mu sync.Mutex
}

// Account is one identity on the target.
type Account struct {
	// Name labels the account in reports and logs, and is how an MCP
	// client picks it. Default: its user name, or account-N.
	Name string `yaml:"name" json:"name"`
	// Hosts are the hosts besides the target's that its credentials may be
	// sent to (an API on another host name): host names, or path.Match
	// patterns such as *.example.com. Credentials are never sent elsewhere.
	Hosts []string `yaml:"hosts,omitempty" json:"hosts,omitempty"`
	// Role is how much the account may do: admin, user (the default), or
	// guest. With roles given, access-control checks try each account's
	// pages as every other account with no more access: peers both ways,
	// and a user or guest on an administrator's pages, never an
	// administrator on others' (it may see everything by design). Without
	// any, the first account's pages as each other account.
	Role string `yaml:"role,omitempty" json:"role,omitempty"`
	// Email is the address the site mails the account at (codes to sign
	// in), when it isn't the user name; it must reach the inbox.
	Email string `yaml:"email,omitempty" json:"email,omitempty"`
	// Registered marks an account the scan made (register): its password
	// may be changed (resetting it), since nobody else uses it.
	Registered bool `yaml:"-" json:"-"`
	// Username is the username a registered account was made with, for a
	// page that asks for it (a reset).
	Username string `yaml:"-" json:"-"`
	// Recovery are the recovery codes the site showed when the scan set up
	// the account's authenticator app (register.totp).
	Recovery []string `yaml:"-" json:"-"`
	// TOTPEnrollment is what setting up the authenticator app showed.
	TOTPEnrollment *TOTPEnrollment `yaml:"-" json:"-"`

	// Sign-in methods; at most one.
	Form    *Form    `yaml:"form,omitempty" json:"form,omitempty"`
	Basic   *Basic   `yaml:"basic,omitempty" json:"basic,omitempty"`
	Digest  *Basic   `yaml:"digest,omitempty" json:"digest,omitempty"` // HTTP Digest: answered when the server asks
	NTLM    *Basic   `yaml:"ntlm,omitempty" json:"ntlm,omitempty"`     // NTLM (and Negotiate's fallback to it); user may be DOMAIN\user
	OAuth2  *OAuth2  `yaml:"oauth2,omitempty" json:"oauth2,omitempty"`
	Command *Command `yaml:"command,omitempty" json:"command,omitempty"`
	Passkey *Passkey `yaml:"passkey,omitempty" json:"passkey,omitempty"`
	Script  *Script  `yaml:"script,omitempty" json:"script,omitempty"`
	// MagicLink signs in by email, through the inbox: the site's sign-in
	// page is given the address, and the link (or code) it emails is used.
	MagicLink *MagicLink `yaml:"magic-link,omitempty" json:"magic_link,omitempty"`

	// Credentials sent as given, alone or with a sign-in method.
	Bearer  *Secret           `yaml:"bearer,omitempty" json:"bearer,omitempty"`   // Authorization: Bearer <token>
	Headers map[string]Secret `yaml:"headers,omitempty" json:"headers,omitempty"` // such as X-API-Key
	Cookie  *Secret           `yaml:"cookie,omitempty" json:"cookie,omitempty"`   // a Cookie header value

	// Check tells a lost session from a page that refuses the account.
	Check Check `yaml:"check,omitempty" json:"check,omitzero"`
}

// Form signs in through the headless browser, on the site's own sign-in
// form: one page, or a username step and then the password.
type Form struct {
	User     string `yaml:"user" json:"user"`
	Password Secret `yaml:"password" json:"password"`
	// URL is the sign-in page (default: the target page, or a usual
	// sign-in path).
	URL string `yaml:"url,omitempty" json:"url,omitempty"`
	// AdminURL is the administration's own sign-in page, where it has one
	// apart from the site's (Joomla's /administrator/): after the site's,
	// the scan signs in there too, with the same credentials, and both
	// sessions' cookies go with its requests, so the administration is
	// crawled and tested.
	AdminURL string `yaml:"admin_url,omitempty" json:"admin_url,omitempty"`
	// TOTP is the secret of the account's authenticator (base32, as the
	// site shows it when setting one up, or the otpauth:// URI its QR code
	// holds): when the site asks for a one-time code after the password,
	// the current one is entered.
	TOTP *Secret `yaml:"totp,omitempty" json:"totp,omitempty"`
	// OnePassword is a 1Password item the user, password, and TOTP secret
	// come from (those given here win).
	OnePassword *OnePassword `yaml:"1password,omitempty" json:"1password,omitempty"`
	// Passkey is a passkey file's contents (see Passkey), for a site that
	// asks for a security key after the password: the virtual
	// authenticator answers its request.
	Passkey *Secret `yaml:"passkey,omitempty" json:"passkey,omitempty"`

	itemURL  string // the 1Password item's website
	resolved bool   // OnePassword has been read
}

// TOTPKey returns the account's authenticator key, if it has one.
func (a *Account) TOTPKey() (totp.Key, bool) {
	var s *Secret
	switch {
	case a == nil:
		return totp.Key{}, false
	case a.Form != nil:
		s = a.Form.TOTP
	case a.Script != nil:
		s = a.Script.TOTP
	}
	if s == nil {
		return totp.Key{}, false
	}
	k, err := totp.Parse(s.Value())
	return k, err == nil
}

// Basic sends HTTP Basic credentials with every request (and holds
// Digest's and NTLM's).
type Basic struct {
	User     string `yaml:"user" json:"user"`
	Password Secret `yaml:"password" json:"password"`
	// OnePassword is a 1Password item the user and password come from.
	OnePassword *OnePassword `yaml:"1password,omitempty" json:"1password,omitempty"`

	resolved bool
}

// OAuth2 gets an access token with the client credentials grant (RFC 6749
// section 4.4), the usual way a service signs in to an API, and sends it
// as a bearer token. A new token is fetched before the old one expires,
// and when a request shows it no longer works.
type OAuth2 struct {
	// TokenURL is the authorization server's token endpoint.
	TokenURL     string `yaml:"token-url" json:"token_url"`
	ClientID     string `yaml:"client-id" json:"client_id"`
	ClientSecret Secret `yaml:"client-secret" json:"client_secret"`
	Scope        Scopes `yaml:"scope,omitempty" json:"scope,omitempty"`
	// Audience is the API the token is for, for servers that want one
	// (Auth0, and others that follow RFC 8707's resource indicators use
	// Params: resource).
	Audience string `yaml:"audience,omitempty" json:"audience,omitempty"`
	// Params are further form parameters for the token request.
	Params map[string]string `yaml:"params,omitempty" json:"params,omitempty"`
	// ClientAuth is how the client authenticates: basic (HTTP Basic, which
	// every server must accept), or body (client_id and client_secret in
	// the form). Default: basic, then body if the server refuses it.
	ClientAuth string `yaml:"client-auth,omitempty" json:"client_auth,omitempty"`
}

// Command gets a token by running a program (a cloud CLI, a script that
// signs in), and sends its output in a header. It is run again when a
// request shows the token no longer works, every Every, and before an
// expiry the output gives.
//
// The program's standard output is the token, trimmed; or a JSON object
// with the token in access_token, accessToken, or token, and its lifetime
// in seconds in expires_in. Its standard error is never shown (it may hold
// secrets): a failure reports only how it ended.
type Command struct {
	// Run is the program and its arguments, run without a shell.
	Run []string `yaml:"run" json:"run"`
	// Header carries the token (default Authorization), after Prefix
	// (default "Bearer " for Authorization, else nothing).
	Header string  `yaml:"header,omitempty" json:"header,omitempty"`
	Prefix *string `yaml:"prefix,omitempty" json:"prefix,omitempty"`
	// Every runs it again this often (0: only when the token stops
	// working, or as its expires_in says).
	Every time.Duration `yaml:"every,omitempty" json:"every,omitempty"`
	// Timeout bounds each run (default 30s).
	Timeout time.Duration `yaml:"timeout,omitempty" json:"timeout,omitempty"`
}

// DefaultCommandTimeout bounds a token command's run.
const DefaultCommandTimeout = 30 * time.Second

// HeaderName returns the header the token goes in.
func (c *Command) HeaderName() string {
	if c.Header == "" {
		return "Authorization"
	}
	return http.CanonicalHeaderKey(c.Header)
}

// HeaderPrefix returns what goes before the token.
func (c *Command) HeaderPrefix() string {
	switch {
	case c.Prefix != nil:
		return *c.Prefix
	case c.HeaderName() == "Authorization":
		return "Bearer "
	}
	return ""
}

func (c *Command) validate() error {
	switch {
	case len(c.Run) == 0 || c.Run[0] == "":
		return errors.New("run is the program and its arguments, as a list")
	case c.Header != "" && !tokenChars.MatchString(c.Header):
		return fmt.Errorf("header %q is not a header name", c.Header)
	case c.HeaderName() == "Cookie":
		return errors.New("header can't be Cookie")
	case c.Every < 0 || c.Timeout < 0:
		return errors.New("every and timeout are durations, such as 10m")
	case c.Every > 0 && c.Every < 10*time.Second:
		return errors.New("every is at least 10s")
	}
	return nil
}

// Renewable reports whether the account can get fresh credentials when
// its session is lost (or before it expires): a sign-in to repeat, or a
// token to fetch again. Credentials given as they are can't be.
func (a *Account) Renewable() bool {
	return a != nil && (a.Form != nil || a.OAuth2 != nil || a.Command != nil || a.Passkey != nil || a.Script != nil || a.MagicLink != nil)
}

// Client authentication methods for OAuth2.
const (
	ClientAuthBasic = "basic"
	ClientAuthBody  = "body"
)

// Scopes are OAuth2 scopes, written as a list or a space-separated string.
type Scopes []string

func (s *Scopes) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*s = strings.Fields(n.Value)
		return nil
	}
	var list []string
	if err := n.Decode(&list); err != nil {
		return err
	}
	*s = list
	return nil
}

// String joins the scopes, as the scope parameter wants them.
func (s Scopes) String() string { return strings.Join(s, " ") }

// Check helps tell a lost session (see httpx.SessionGuard).
type Check struct {
	// URL is a page that needs the session, requested to confirm it was
	// lost.
	URL string `yaml:"url,omitempty" json:"url,omitempty"`
	// LoggedIn matches URL while signed in (Sign out); LoggedOut matches
	// pages or redirects shown when the session is lost (Your session has
	// expired).
	LoggedIn  *Pattern `yaml:"logged-in,omitempty" json:"logged_in,omitempty"`
	LoggedOut *Pattern `yaml:"logged-out,omitempty" json:"logged_out,omitempty"`
}

// Pattern is a regular expression, written as a string.
type Pattern struct{ *regexp.Regexp }

// NewPattern compiles expr.
func NewPattern(expr string) (*Pattern, error) {
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, err
	}
	return &Pattern{re}, nil
}

func (p *Pattern) UnmarshalYAML(n *yaml.Node) error {
	re, err := regexp.Compile(n.Value)
	if err != nil {
		return err
	}
	p.Regexp = re
	return nil
}

func (p Pattern) MarshalYAML() (any, error) { return p.String(), nil }

func (p Pattern) MarshalText() ([]byte, error) { return []byte(p.String()), nil }

// Re returns the regular expression, or nil.
func (p *Pattern) Re() *regexp.Regexp {
	if p == nil {
		return nil
	}
	return p.Regexp
}

// Method kinds, as Kind reports them.
const (
	KindForm    = "form"
	KindBasic   = "basic"
	KindDigest  = "digest"
	KindNTLM    = "ntlm"
	KindOAuth2  = "oauth2"
	KindCommand = "command"
	KindPasskey = "passkey"
	KindScript  = "script"
	KindMagic   = "magic-link"
	KindStatic  = "static" // only credentials sent as given
)

// Roles, from the most access to the least.
const (
	RoleAdmin = "admin"
	RoleUser  = "user"
	RoleGuest = "guest"
)

// Rank orders accounts by access: 3 for an administrator, 2 for a user, 1
// for a guest.
func (a *Account) Rank() int {
	switch a.Role {
	case RoleAdmin:
		return 3
	case RoleGuest:
		return 1
	}
	return 2
}

// RoleName returns the account's role, user when none is given.
func (a *Account) RoleName() string {
	if a.Role == "" {
		return RoleUser
	}
	return a.Role
}

// Pair is an account whose pages another is tried on.
type Pair struct{ Owner, Reader *Account }

// Pairs returns the pairs access-control checks compare: with roles given,
// each account's pages paired with every other account that has no more
// access than it (Rank), peers both ways and never an administrator as a
// reader of another's pages, the first account's pairs first. Without any
// role, as before roles: the first account's pages as each other account
// (the second account given as a peer of the first, or one with less
// access, as --login-user2 asks).
func (c *Config) Pairs() []Pair {
	if c == nil || len(c.Accounts) < 2 {
		return nil
	}
	var out []Pair
	roles := false
	for _, a := range c.Accounts {
		roles = roles || a.Role != ""
	}
	if !roles {
		for _, reader := range c.Accounts[1:] {
			out = append(out, Pair{c.Accounts[0], reader})
		}
		return out
	}
	for _, owner := range c.Accounts {
		for _, reader := range c.Accounts {
			if owner != reader && reader.Rank() <= owner.Rank() {
				out = append(out, Pair{owner, reader})
			}
		}
	}
	return out
}

// Primary returns the scan's own account, or nil.
func (c *Config) Primary() *Account { return c.at(0) }

// Second returns the account access-control checks try the first's pages
// as, or nil.
func (c *Config) Second() *Account { return c.at(1) }

func (c *Config) at(i int) *Account {
	if c == nil || i >= len(c.Accounts) {
		return nil
	}
	return c.Accounts[i]
}

// Empty reports whether there are no accounts, and none to make.
func (c *Config) Empty() bool { return c == nil || (len(c.Accounts) == 0 && c.Register == nil) }

// Add adds accounts the scan made (registration): the first as the scan's
// own when there's none.
func (c *Config) Add(accounts ...*Account) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Accounts = append(c.Accounts, accounts...)
}

// Find returns the named account, or nil.
func (c *Config) Find(name string) *Account {
	if c == nil {
		return nil
	}
	for _, a := range c.Accounts {
		if strings.EqualFold(a.Name, name) {
			return a
		}
	}
	return nil
}

// Pick returns a Config of the named accounts, in the order given: the
// first named is the scan's own. Names not in c are an error.
func (c *Config) Pick(names []string) (*Config, error) {
	out := &Config{}
	if c != nil {
		out.Inbox, out.Register = c.Inbox, c.Register
	}
	for _, n := range names {
		a := c.Find(n)
		if a == nil {
			return nil, fmt.Errorf("no account named %q (available: %s)", n, strings.Join(c.Names(), ", "))
		}
		if slices.Contains(out.Accounts, a) {
			return nil, fmt.Errorf("account %q named twice", n)
		}
		out.Accounts = append(out.Accounts, a)
	}
	return out, nil
}

// Names returns the accounts' names.
func (c *Config) Names() []string {
	if c == nil {
		return nil
	}
	var out []string
	for _, a := range c.Accounts {
		out = append(out, a.Name)
	}
	return out
}

// Kind returns the account's sign-in method: KindForm, KindBasic, or
// KindStatic (only credentials sent as given).
func (a *Account) Kind() string {
	switch {
	case a.Form != nil:
		return KindForm
	case a.Basic != nil:
		return KindBasic
	case a.Digest != nil:
		return KindDigest
	case a.NTLM != nil:
		return KindNTLM
	case a.OAuth2 != nil:
		return KindOAuth2
	case a.Command != nil:
		return KindCommand
	case a.Passkey != nil:
		return KindPasskey
	case a.Script != nil:
		return KindScript
	case a.MagicLink != nil:
		return KindMagic
	}
	return KindStatic
}

// Browser reports whether the account signs in through the headless
// browser (and so has a sign-in page, and a session the browser holds).
func (a *Account) Browser() bool {
	return a != nil && (a.Form != nil || a.Passkey != nil || a.Script != nil || a.MagicLink != nil)
}

// User returns the account's user name, if its method has one.
func (a *Account) User() string {
	if a == nil {
		return ""
	}
	if a.Form != nil {
		return a.Form.User
	}
	if a.Script != nil {
		return a.Script.User
	}
	if a.MagicLink != nil {
		return a.MagicLink.Email
	}
	if a.Passkey != nil {
		if a.Passkey.User != "" {
			return a.Passkey.User
		}
		if k, ok := a.PasskeyKey(); ok {
			return k.UserName
		}
		return ""
	}
	if b := a.httpAuth(); b != nil {
		return b.User
	}
	return ""
}

// Password returns the account's password, if its method has one.
func (a *Account) Password() string {
	if a == nil {
		return ""
	}
	if a.Form != nil {
		return a.Form.Password.Value()
	}
	if a.Script != nil {
		return a.Script.Password.Value()
	}
	if b := a.httpAuth(); b != nil {
		return b.Password.Value()
	}
	return ""
}

// httpAuth returns the account's HTTP authentication credentials (Basic,
// Digest, or NTLM), or nil.
func (a *Account) httpAuth() *Basic {
	switch {
	case a.Basic != nil:
		return a.Basic
	case a.Digest != nil:
		return a.Digest
	case a.NTLM != nil:
		return a.NTLM
	}
	return nil
}

// Challenge returns the scheme of an account whose credentials answer the
// server's challenge (KindDigest, KindNTLM), or "".
func (a *Account) Challenge() string {
	switch {
	case a == nil:
		return ""
	case a.Digest != nil:
		return KindDigest
	case a.NTLM != nil:
		return KindNTLM
	}
	return ""
}

// ItemURL returns the website of the account's 1Password item, if any: the
// sign-in page, when it's on the target's host and none is configured.
func (a *Account) ItemURL() string {
	if a == nil || a.Form == nil {
		return ""
	}
	return a.Form.itemURL
}

// LoginURL returns the configured sign-in page, if any.
func (a *Account) LoginURL() string {
	switch {
	case a == nil:
		return ""
	case a.Form != nil:
		return a.Form.URL
	case a.Passkey != nil:
		return a.Passkey.URL
	case a.Script != nil:
		return a.Script.FirstURL()
	case a.MagicLink != nil:
		return a.MagicLink.URL
	}
	return ""
}

// Static returns the credentials the account sends as given: a Cookie
// header value and headers (Basic's and Bearer's Authorization among
// them).
func (a *Account) Static() (cookie string, headers http.Header) {
	headers = http.Header{}
	if a.Basic != nil {
		req := &http.Request{Header: headers}
		req.SetBasicAuth(a.Basic.User, a.Basic.Password.Value())
	}
	if a.Bearer != nil {
		headers.Set("Authorization", "Bearer "+a.Bearer.Value())
	}
	for _, k := range sortedKeys(a.Headers) {
		headers.Set(k, a.Headers[k].Value())
	}
	if a.Cookie != nil {
		cookie = a.Cookie.Value()
	}
	return cookie, headers
}

// Secrets returns every secret value the account holds, and the header
// values made from them, for redaction.
func (a *Account) Secrets() []string {
	var out []string
	add := func(s string) {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	add(a.Password())
	if a.Form != nil && a.Form.TOTP != nil {
		add(a.Form.TOTP.Value())
	}
	if a.Script != nil && a.Script.TOTP != nil {
		add(a.Script.TOTP.Value())
	}
	if k, ok := a.PasskeyKey(); ok {
		f := k.File()
		add(f.PrivateKey)
		if a.Passkey != nil {
			add(a.Passkey.Credential.Value())
		} else {
			add(a.Form.Passkey.Value())
		}
	}
	if a.OAuth2 != nil {
		add(a.OAuth2.ClientSecret.Value())
	}
	if a.Bearer != nil {
		add(a.Bearer.Value())
	}
	for _, v := range a.Headers {
		add(v.Value())
	}
	if a.Cookie != nil {
		add(a.Cookie.Value())
		for _, part := range strings.Split(a.Cookie.Value(), ";") {
			if _, v, ok := strings.Cut(strings.TrimSpace(part), "="); ok {
				add(v)
			}
		}
	}
	_, h := a.Static()
	if v := h.Get("Authorization"); v != "" {
		add(v)
		if _, cred, ok := strings.Cut(v, " "); ok {
			add(cred)
		}
	}
	return out
}

// SendsTo reports whether the account's credentials may be sent to host,
// on a scan of target (a host name).
func (a *Account) SendsTo(target, host string) bool {
	host = normHost(host)
	return host == normHost(target) || a.Lists(host)
}

// Lists reports whether the account's hosts name host. An MCP server's
// agents may use an account only on a target it lists: its credentials
// (a form's password among them) go nowhere the operator didn't name.
func (a *Account) Lists(host string) bool {
	host = normHost(host)
	for _, p := range a.Hosts {
		if ok, _ := path.Match(normHost(p), host); ok {
			return true
		}
	}
	return false
}

func normHost(h string) string {
	return strings.ToLower(strings.TrimSuffix(strings.Trim(h, "[]"), "."))
}

// Validate checks the configuration and fills in defaults (names).
func (c *Config) Validate() error {
	if c == nil {
		return nil
	}
	seen := map[string]bool{}
	var errs []error
	if c.Inbox != nil {
		if err := c.Inbox.validate(); err != nil {
			errs = append(errs, fmt.Errorf("inbox: %w", err))
		}
	}
	if r := c.Register; r != nil {
		switch {
		case c.Inbox == nil:
			errs = append(errs, errors.New("register: needs an inbox, for the accounts' addresses and their confirmation emails"))
		case c.Inbox != nil && !c.Inbox.OOB && !c.Inbox.PlusAddressing() && r.Accounts() > 1:
			errs = append(errs, errors.New("register: more than one account needs plus-addressing (or oob: true), for an address each"))
		case r.Count < 0 || r.Count > MaxRegister:
			errs = append(errs, fmt.Errorf("register: count is 1 to %d", MaxRegister))
		}
		if r.Invite != nil && r.Invite.off {
			r.Invite = nil
		}
		if r.Invite != nil {
			if _, err := c.Inviter(); err != nil {
				errs = append(errs, fmt.Errorf("register: invite: %w", err))
			}
		}
	}
	for i, a := range c.Accounts {
		if a == nil {
			errs = append(errs, fmt.Errorf("account %d is empty", i+1))
			continue
		}
		if err := a.resolveOnePassword(context.Background()); err != nil {
			errs = append(errs, fmt.Errorf("account %d: %w", i+1, err))
			continue
		}
		if a.Name == "" && nameChars.MatchString(a.User()) {
			a.Name = a.User()
		}
		if a.Name == "" {
			a.Name = fmt.Sprintf("account-%d", i+1)
		}
		label := fmt.Sprintf("account %q", a.Name)
		if seen[strings.ToLower(a.Name)] {
			errs = append(errs, fmt.Errorf("%s: two accounts have this name", label))
		}
		seen[strings.ToLower(a.Name)] = true
		if err := a.validate(); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", label, err))
		}
		if a.MagicLink != nil && (c.Inbox == nil || c.Inbox.OOB) {
			errs = append(errs, fmt.Errorf("%s: magic-link needs an inbox (imap or pop3) that the site's email to %s reaches", label, a.MagicLink.Email))
		}
	}
	return errors.Join(errs...)
}

// nameChars are the characters an account name may hold.
var nameChars = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@+-]*$`)

// tokenChars is an RFC 9110 token: a header name.
var tokenChars = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

func (a *Account) validate() error {
	if !nameChars.MatchString(a.Name) {
		return errors.New("a name holds letters, digits, and . _ @ + - only")
	}
	switch a.Role {
	case "", RoleAdmin, RoleUser, RoleGuest:
	default:
		return fmt.Errorf("role is admin, user, or guest, not %q", a.Role)
	}
	methods := 0
	if a.Form != nil {
		methods++
		if a.Form.User == "" || !a.Form.Password.IsSet() {
			if a.Form.OnePassword != nil {
				return fmt.Errorf("the 1Password item %s has no username or password", a.Form.OnePassword)
			}
			return errors.New("form needs user and password")
		}
		if a.Form.URL != "" {
			if _, err := url.Parse(a.Form.URL); err != nil {
				return fmt.Errorf("form url: %w", err)
			}
		}
		if a.Form.TOTP != nil {
			if _, err := totp.Parse(a.Form.TOTP.Value()); err != nil {
				return fmt.Errorf("form totp: %w", err)
			}
		}
		if a.Form.Passkey != nil {
			if _, err := ParsePasskey(a.Form.Passkey.Value()); err != nil {
				return fmt.Errorf("form passkey: %w", err)
			}
		}
	}
	for _, m := range []struct {
		key string
		b   *Basic
	}{{"basic", a.Basic}, {"digest", a.Digest}, {"ntlm", a.NTLM}} {
		if m.b == nil {
			continue
		}
		methods++
		if m.b.User == "" && m.b.OnePassword != nil {
			return fmt.Errorf("the 1Password item %s has no username", m.b.OnePassword)
		}
		if m.b.User == "" || strings.Contains(m.b.User, ":") {
			return fmt.Errorf("%s needs a user, without a colon", m.key)
		}
	}
	if a.OAuth2 != nil {
		methods++
		if err := a.OAuth2.validate(); err != nil {
			return fmt.Errorf("oauth2: %w", err)
		}
	}
	if a.Command != nil {
		methods++
		if err := a.Command.validate(); err != nil {
			return fmt.Errorf("command: %w", err)
		}
	}
	if a.Script != nil {
		methods++
		if err := a.Script.load(); err != nil {
			return fmt.Errorf("script: %w", err)
		}
		if a.Script.TOTP != nil {
			if _, err := totp.Parse(a.Script.TOTP.Value()); err != nil {
				return fmt.Errorf("script totp: %w", err)
			}
		}
	}
	if a.MagicLink != nil {
		methods++
		if p, err := mail.ParseAddress(a.MagicLink.Email); err != nil || p.Address != a.MagicLink.Email {
			return fmt.Errorf("magic-link email %q is not an email address", a.MagicLink.Email)
		}
	}
	if a.Passkey != nil {
		methods++
		if !a.Passkey.Credential.IsSet() {
			return errors.New("passkey needs credential (a passkey file: yawast auth passkey register writes one)")
		}
		if _, err := ParsePasskey(a.Passkey.Credential.Value()); err != nil {
			return fmt.Errorf("passkey: %w", err)
		}
	}
	if methods > 1 {
		return errors.New("give one sign-in method (form, script, magic-link, passkey, basic, digest, ntlm, oauth2, or command)")
	}
	if methods == 0 && a.Bearer == nil && len(a.Headers) == 0 && a.Cookie == nil {
		return errors.New("no credentials: give a sign-in method (form, script, magic-link, passkey, basic, digest, ntlm, oauth2, command), or bearer, headers, or cookie")
	}
	auths := 0
	if a.httpAuth() != nil {
		auths++
	}
	if a.OAuth2 != nil {
		auths++
	}
	if a.Bearer != nil {
		auths++
	}
	if a.Command != nil && a.Command.HeaderName() == "Authorization" {
		auths++
	}
	for k := range a.Headers {
		if a.Command != nil && http.CanonicalHeaderKey(k) == a.Command.HeaderName() && a.Command.HeaderName() != "Authorization" {
			return fmt.Errorf("headers: %s is the command's header", a.Command.HeaderName())
		}
		if !tokenChars.MatchString(k) {
			return fmt.Errorf("headers: %q is not a header name", k)
		}
		switch http.CanonicalHeaderKey(k) {
		case "Authorization":
			auths++
		case "Cookie":
			return errors.New("headers: give cookies as cookie")
		}
	}
	if auths > 1 {
		return errors.New("basic, digest, ntlm, oauth2, command, bearer, and an Authorization header each set Authorization: give one")
	}
	for _, h := range a.Hosts {
		if _, err := path.Match(h, ""); err != nil || h == "" || strings.ContainsAny(h, "/:") {
			return fmt.Errorf("hosts: %q is not a host name or pattern", h)
		}
	}
	if a.Check.URL != "" {
		if _, err := url.Parse(a.Check.URL); err != nil {
			return fmt.Errorf("check url: %w", err)
		}
	}
	return nil
}

func (o *OAuth2) validate() error {
	u, err := url.Parse(o.TokenURL)
	switch {
	case o.TokenURL == "":
		return errors.New("token-url is required")
	case err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "":
		return fmt.Errorf("token-url %q is not an http or https URL", o.TokenURL)
	case o.ClientID == "":
		return errors.New("client-id is required")
	case !o.ClientSecret.IsSet():
		return errors.New("client-secret is required")
	}
	switch o.ClientAuth {
	case "", ClientAuthBasic, ClientAuthBody:
	default:
		return fmt.Errorf("client-auth is basic or body, not %q", o.ClientAuth)
	}
	for k := range o.Params {
		switch k {
		case "grant_type", "client_id", "client_secret", "scope", "audience":
			return fmt.Errorf("params: give %s with its own key", k)
		}
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// Summary describes an account without its secrets: for MCP clients
// choosing accounts, and for reports.
type Summary struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
	User string `json:"user,omitempty"`
	Role string `json:"role"`
	// Client is an OAuth2 account's client ID.
	Client string   `json:"client,omitempty"`
	Hosts  []string `json:"hosts,omitempty"`
	// Sends names the credentials sent as given (bearer, the header names,
	// cookie), not their values.
	Sends []string `json:"sends,omitempty"`
}

// Summarize describes the account.
func (a *Account) Summarize() Summary {
	s := Summary{Name: a.Name, Kind: a.Kind(), User: a.User(), Role: a.RoleName(), Hosts: a.Hosts}
	if a.OAuth2 != nil {
		s.Client = a.OAuth2.ClientID
	}
	if a.Command != nil {
		s.Sends = append(s.Sends, "a token from "+filepath.Base(a.Command.Run[0])+" in the "+a.Command.HeaderName()+" header")
	}
	if a.Bearer != nil {
		s.Sends = append(s.Sends, "bearer token")
	}
	for _, k := range sortedKeys(a.Headers) {
		s.Sends = append(s.Sends, http.CanonicalHeaderKey(k)+" header")
	}
	if a.Cookie != nil {
		s.Sends = append(s.Sends, "cookie")
	}
	return s
}

// Accounts returns a Config of the accounts given, the first the scan's
// own (for tests, and callers that build accounts themselves).
func Accounts(accounts ...*Account) *Config { return &Config{Accounts: accounts} }

// FormLogin returns an account that signs in on the site's form.
func FormLogin(user, password, loginURL string) *Account {
	return &Account{Name: user, Form: &Form{User: user, Password: NewSecret(password), URL: loginURL}}
}

// TOTPEnrollment is what setting up an account's authenticator app showed:
// the page it was set up on, the other sites the page sent its secret to,
// and the page that showed the secret again afterwards, if any.
type TOTPEnrollment struct {
	Page       string
	SentTo     []string
	ShownAgain string
	// Reauth says setting it up asked for the password again (or another
	// proof) first.
	Reauth bool
}
