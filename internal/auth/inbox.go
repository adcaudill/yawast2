package auth

import (
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Inbox is a mailbox the scan reads the target's email in: codes it sends
// to sign in, and (to come) confirmation and sign-in links. It belongs to
// the whole auth section, not one account. Either a mailbox the scan reads
// over IMAP or POP3, or (oob: true) addresses on the scan's interactsh
// server (--oob), for mail sent to addresses the scan makes.
//
//	inbox:
//	  address: scan@example.com      # its address; plus-addressing makes scan+<tag>@example.com
//	  imap: {host: mail.example.com, user: scan@example.com, password: {env: INBOX_PASSWORD}}
//	  # or pop3: {host: ..., user: ..., password: ...}
//	  # tls: implicit (993, 995; the default), starttls (143, 110), or none
type Inbox struct {
	Address string      `yaml:"address,omitempty" json:"address,omitempty"`
	IMAP    *MailServer `yaml:"imap,omitempty" json:"imap,omitempty"`
	POP3    *MailServer `yaml:"pop3,omitempty" json:"pop3,omitempty"`
	OOB     bool        `yaml:"oob,omitempty" json:"oob,omitempty"`
	Plus    *bool       `yaml:"plus-addressing,omitempty" json:"plus_addressing,omitempty"`
	// Wait is how long to wait for a message (default 2m).
	Wait time.Duration `yaml:"wait,omitempty" json:"wait,omitempty"`
}

// MailServer is an IMAP or POP3 server and the mailbox's credentials.
type MailServer struct {
	Host     string `yaml:"host" json:"host"`
	Port     int    `yaml:"port,omitempty" json:"port,omitempty"`
	User     string `yaml:"user" json:"user"`
	Password Secret `yaml:"password" json:"password"`
	// TLS is implicit (the default), starttls, or none (only for a server
	// on this machine or a lab's).
	TLS string `yaml:"tls,omitempty" json:"tls,omitempty"`
	// Mailbox is the IMAP folder (default INBOX).
	Mailbox string `yaml:"mailbox,omitempty" json:"mailbox,omitempty"`
	// Insecure skips verifying the server's certificate (a lab's own).
	Insecure bool `yaml:"insecure,omitempty" json:"insecure,omitempty"`
}

// TLS modes for a mail server.
const (
	MailTLSImplicit = "implicit"
	MailTLSStartTLS = "starttls"
	MailTLSNone     = "none"
)

// PlusAddressing reports whether addresses the scan makes are plus-addresses
// of Address (the default).
func (i *Inbox) PlusAddressing() bool { return i.Plus == nil || *i.Plus }

func (i *Inbox) validate() error {
	given := 0
	for _, b := range []bool{i.IMAP != nil, i.POP3 != nil, i.OOB} {
		if b {
			given++
		}
	}
	switch {
	case given == 0:
		return errors.New("give imap, pop3, or oob: true")
	case given > 1:
		return errors.New("give one of imap, pop3, or oob: true")
	case i.OOB && i.Address != "":
		return errors.New("an oob inbox makes its own addresses: leave address out")
	case !i.OOB && i.Address == "":
		return errors.New("give the mailbox's address")
	case i.Wait < 0:
		return errors.New("wait is a duration, such as 2m")
	}
	if i.Address != "" {
		if a, err := mail.ParseAddress(i.Address); err != nil || a.Address != i.Address {
			return fmt.Errorf("address %q is not an email address", i.Address)
		}
	}
	for name, s := range map[string]*MailServer{"imap": i.IMAP, "pop3": i.POP3} {
		if s == nil {
			continue
		}
		switch {
		case s.Host == "" || s.User == "" || !s.Password.IsSet():
			return fmt.Errorf("%s needs host, user, and password", name)
		case s.Port < 0 || s.Port > 65535:
			return fmt.Errorf("%s port %d isn't a port", name, s.Port)
		}
		switch s.TLS {
		case "", MailTLSImplicit, MailTLSStartTLS, MailTLSNone:
		default:
			return fmt.Errorf("%s tls is implicit, starttls, or none, not %q", name, s.TLS)
		}
	}
	return nil
}

// Secrets returns the inbox's password, for redaction.
func (i *Inbox) Secrets() []string {
	var out []string
	for _, s := range []*MailServer{i.IMAP, i.POP3} {
		if s != nil && s.Password.Value() != "" {
			out = append(out, s.Password.Value())
		}
	}
	return out
}

// EmailOf returns the address the site mails the account at: its email,
// or its user name when that is an address.
func (a *Account) EmailOf() string {
	if a == nil {
		return ""
	}
	if a.Email != "" {
		return a.Email
	}
	if a.MagicLink != nil {
		return a.MagicLink.Email
	}
	if u := a.User(); strings.Contains(u, "@") {
		if p, err := mail.ParseAddress(u); err == nil {
			return p.Address
		}
	}
	return ""
}

// MagicLink signs in by email: the site's sign-in page (URL, or one found)
// is given Email, and the link it emails (on the target's host) is
// followed, or the code it emails is entered. The inbox must receive mail
// to Email.
//
//	magic-link: {email: scan+alice@example.com, url: /signin/}
type MagicLink struct {
	Email string `yaml:"email" json:"email"`
	URL   string `yaml:"url,omitempty" json:"url,omitempty"`
}

// Register has the scan make accounts of its own (opt-in: it creates
// accounts on the target): each with an address from the inbox (a
// plus-address, or an interactsh address) and a random password, through
// the site's sign-up form, confirmed by the link the site emails, if any.
// Those that then sign in are used: the first as the scan's account when
// none is given, the others alongside as peers (so access-control checks
// have accounts to compare).
//
//	register:
//	  count: 2                  # accounts to make (default 1, at most 5)
//	  url: /user/sign_up        # the sign-up page (default: found)
//	  fields: {company: Lab}    # values for other fields, by name
type Register struct {
	Count  int               `yaml:"count,omitempty" json:"count,omitempty"`
	URL    string            `yaml:"url,omitempty" json:"url,omitempty"`
	Fields map[string]string `yaml:"fields,omitempty" json:"fields,omitempty"`
	// TOTP sets up an authenticator app (TOTP) on each account made, where
	// the site offers one: the account then signs in with its codes, and
	// the second factor's checks have one to test.
	TOTP bool `yaml:"totp,omitempty" json:"totp,omitempty"`
	// TOTPURL is the page that sets one up (default: found).
	TOTPURL string `yaml:"totp_url,omitempty" json:"totp_url,omitempty"`
	// Invite makes the accounts by invitation, on a site without sign-up
	// of its own.
	Invite *Invite `yaml:"invite,omitempty" json:"invite,omitempty"`
}

// Invite has an account given to the scan (an administrator's, or any
// user's who may) invite the accounts Register makes: through the site's
// own form that invites or adds a user. Each invitation is then taken up:
// the link the site emails (or shows) followed and a password set, or the
// password it was given signed in with.
//
//	register:
//	  invite: true              # by the account with role: admin
//	  invite:
//	    by: carol               # the account that invites
//	    url: /settings/members  # the page that invites (default: found)
//	    role: Viewer            # the role to give (default: an ordinary one)
type Invite struct {
	By   string `yaml:"by,omitempty" json:"by,omitempty"`
	URL  string `yaml:"url,omitempty" json:"url,omitempty"`
	Role string `yaml:"role,omitempty" json:"role,omitempty"`
	off  bool   // invite: false
}

// UnmarshalYAML reads invite: true (or false), or its settings, strictly:
// a node's own decoding doesn't refuse unknown keys.
func (v *Invite) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		var on bool
		if err := n.Decode(&on); err != nil {
			return errors.New("invite: is true, or has by, url, and role")
		}
		v.off = !on
		return nil
	}
	if n.Kind == yaml.MappingNode {
		for i := 0; i < len(n.Content); i += 2 {
			switch k := n.Content[i].Value; k {
			case "by", "url", "role":
			default:
				return fmt.Errorf("invite: unknown key %q (it has by, url, and role)", k)
			}
		}
	}
	type plain Invite
	return n.Decode((*plain)(v))
}

// Inviter returns the account that invites the ones the scan registers:
// the one register.invite names; or the first administrator given; or the
// only account given. An error says why there's none.
func (c *Config) Inviter() (*Account, error) {
	if c == nil || c.Register == nil || c.Register.Invite == nil {
		return nil, errors.New("no invitations are set up")
	}
	if by := c.Register.Invite.By; by != "" {
		switch a := c.Find(by); {
		case a == nil:
			return nil, fmt.Errorf("%q isn't one of the scan's accounts", by)
		case !a.Browser():
			return nil, fmt.Errorf("%s doesn't sign in through the browser, which inviting needs", by)
		default:
			return a, nil
		}
	}
	var given []*Account
	for _, a := range c.Accounts {
		if a == nil || a.Registered || !a.Browser() {
			continue
		}
		if a.RoleName() == RoleAdmin {
			return a, nil
		}
		given = append(given, a)
	}
	if len(given) == 1 {
		return given[0], nil
	}
	return nil, errors.New("name the account that invites (by), or give one role: admin; it must sign in through the browser")
}

// MaxRegister bounds the accounts a scan makes.
const MaxRegister = 5

// Accounts returns how many accounts to make.
func (r *Register) Accounts() int {
	if r == nil {
		return 0
	}
	if r.Count == 0 {
		return 1
	}
	return r.Count
}
