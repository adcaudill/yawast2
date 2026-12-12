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
}

// Legacy builds the accounts the --login-* flags describe: --login-user,
// and --login-user2 as the second. nil when no flag is set.
func Legacy(o LegacyOptions) (*Config, error) {
	if o.User == "" {
		switch {
		case o.User2 != "":
			return nil, errors.New("--login-user2 needs --login-user")
		case o.CheckURL != "" || o.LoggedIn != "" || o.LoggedOut != "":
			return nil, errors.New("--login-check-url, --logged-in-match, and --logged-out-match need --login-user")
		case o.URL != "" || o.Password != "":
			return nil, errors.New("--login-password and --login-url need --login-user")
		}
		return nil, nil
	}
	if o.Password == "" {
		return nil, errors.New("--login-user needs --login-password (or YAWAST_LOGIN_PASSWORD)")
	}
	a := &Account{Form: &Form{User: o.User, Password: NewSecret(o.Password), URL: o.URL}, Check: Check{URL: o.CheckURL}}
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
	if o.User2 != "" {
		if o.Password2 == "" {
			return nil, errors.New("--login-user2 needs --login-password2 (or YAWAST_LOGIN_PASSWORD2)")
		}
		c.Accounts = append(c.Accounts, &Account{Form: &Form{User: o.User2, Password: NewSecret(o.Password2), URL: o.URL}})
	} else if o.Password2 != "" {
		return nil, errors.New("--login-password2 needs --login-user2")
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}
