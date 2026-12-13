package auth

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"go.yaml.in/yaml/v3"
)

// Parse reads a configuration file's auth section (YAML), strictly: an
// unknown key is an error, so a misspelled one isn't silently ignored.
//
//	accounts:
//	  - name: alice
//	    form: {user: alice@example.com, password: {env: ALICE_PASSWORD}, url: /login}
//	    check: {url: /account, logged-in: Sign out}
//	  - name: bob
//	    form: {user: bob@example.com, password: {env: BOB_PASSWORD}}
func Parse(b []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	c := &Config{}
	if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// ParseValue reads an auth section already decoded from a larger document
// (a map, after ${NAME} expansion).
func ParseValue(v any) (*Config, error) {
	b, err := yaml.Marshal(v)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// LegacyOptions are the --login-* flags.
type LegacyOptions struct {
	User, Password, URL           string
	CheckURL, LoggedIn, LoggedOut string
	User2, Password2              string
	// OnePassword and OnePassword2 are 1Password items (--login-1password,
	// --login-1password2) the accounts' credentials come from.
	OnePassword, OnePassword2 string
}

// Legacy builds the accounts the --login-* flags describe: --login-user,
// and --login-user2 as the second. nil when no flag is set.
func Legacy(o LegacyOptions) (*Config, error) {
	if o.User == "" && o.OnePassword == "" {
		switch {
		case o.User2 != "" || o.OnePassword2 != "":
			return nil, errors.New("--login-user2 needs --login-user")
		case o.CheckURL != "" || o.LoggedIn != "" || o.LoggedOut != "":
			return nil, errors.New("--login-check-url, --logged-in-match, and --logged-out-match need --login-user")
		case o.URL != "" || o.Password != "":
			return nil, errors.New("--login-password and --login-url need --login-user")
		}
		return nil, nil
	}
	if o.Password == "" && o.OnePassword == "" {
		return nil, errors.New("--login-user needs --login-password (or YAWAST_LOGIN_PASSWORD, or --login-1password)")
	}
	a := &Account{Form: legacyForm(o.User, o.Password, o.OnePassword, o.URL), Check: Check{URL: o.CheckURL}}
	for _, m := range []struct {
		name, expr string
		dst        **Pattern
	}{{"logged-in-match", o.LoggedIn, &a.Check.LoggedIn}, {"logged-out-match", o.LoggedOut, &a.Check.LoggedOut}} {
		if m.expr == "" {
			continue
		}
		p, err := NewPattern(m.expr)
		if err != nil {
			return nil, fmt.Errorf("--%s: %w", m.name, err)
		}
		*m.dst = p
	}
	c := &Config{Accounts: []*Account{a}}
	if o.User2 != "" || o.OnePassword2 != "" {
		if o.Password2 == "" && o.OnePassword2 == "" {
			return nil, errors.New("--login-user2 needs --login-password2 (or YAWAST_LOGIN_PASSWORD2, or --login-1password2)")
		}
		c.Accounts = append(c.Accounts, &Account{Form: legacyForm(o.User2, o.Password2, o.OnePassword2, o.URL)})
	} else if o.Password2 != "" {
		return nil, errors.New("--login-password2 needs --login-user2")
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// legacyForm is a form account from flags: a user and password, and a
// 1Password item for what they don't give.
func legacyForm(user, password, item, loginURL string) *Form {
	f := &Form{User: user, URL: loginURL}
	if password != "" {
		f.Password = NewSecret(password)
	}
	if item != "" {
		ref := ParseOnePassword(item)
		f.OnePassword = &ref
	}
	return f
}
