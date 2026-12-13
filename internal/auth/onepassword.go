package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// OnePassword names a 1Password item an account's credentials come from,
// read with the 1Password CLI (op) when the configuration is loaded: its
// username, password, and one-time password (TOTP) secret, and its website
// as the sign-in page when that's on the target's host. op must be
// installed and signed in (1Password's app integration, a service account
// token in OP_SERVICE_ACCOUNT_TOKEN, or op signin).
//
// Written as the item's ID or name, op://Vault/Item, or a mapping:
//
//	1password: {item: Gitea admin, vault: Work, account: my.1password.com}
type OnePassword struct {
	Item    string `yaml:"item" json:"item"`
	Vault   string `yaml:"vault,omitempty" json:"vault,omitempty"`
	Account string `yaml:"account,omitempty" json:"account,omitempty"` // with several 1Password accounts signed in
}

func (o *OnePassword) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*o = ParseOnePassword(n.Value)
		return nil
	}
	type plain OnePassword
	var p plain
	if err := n.Decode(&p); err != nil {
		return err
	}
	*o = OnePassword(p)
	return nil
}

// ParseOnePassword reads an item reference: an ID or name, or
// op://Vault/Item.
func ParseOnePassword(s string) OnePassword {
	s = strings.TrimSpace(s)
	if rest, ok := strings.CutPrefix(s, "op://"); ok {
		if vault, item, ok := strings.Cut(rest, "/"); ok {
			return OnePassword{Item: item, Vault: vault}
		}
		return OnePassword{Item: rest}
	}
	return OnePassword{Item: s}
}

func (o OnePassword) String() string {
	if o.Vault != "" {
		return "op://" + o.Vault + "/" + o.Item
	}
	return o.Item
}

// opItem is what yawast reads of an item.
type opItem struct {
	User, Password, TOTP string
	URL                  string // the item's primary website
}

// opTimeout bounds an op call: long enough to approve it in the 1Password
// app (Touch ID, or the app's prompt).
const opTimeout = 2 * time.Minute

// runOp runs op with args, returning its output, or an error saying why
// it failed (op's own message, which names no secret). A variable, for
// tests.
var runOp = func(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "op", args...) //nolint:gosec // op, with an item or reference from the operator's configuration
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		switch {
		case errors.Is(err, exec.ErrNotFound):
			return nil, errors.New("the 1Password CLI (op) isn't installed, or isn't on PATH")
		case ctx.Err() == context.DeadlineExceeded:
			return nil, fmt.Errorf("op didn't answer within %s (approve it in the 1Password app?)", opTimeout)
		}
		return nil, fmt.Errorf("op: %s", opMessage(errb.String()))
	}
	return out.Bytes(), nil
}

// opMessage is op's error message, without its "[ERROR] date time" prefix.
func opMessage(stderr string) string {
	line := strings.TrimSpace(stderr)
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = line[:i]
	}
	if rest, ok := strings.CutPrefix(line, "[ERROR] "); ok {
		// 2026/12/12 21:40:24 "x" isn't an item...
		if f := strings.SplitN(rest, " ", 3); len(f) == 3 {
			line = f[2]
		}
	}
	if line == "" {
		return "failed"
	}
	return line
}

// fetch reads the item.
func (o OnePassword) fetch(ctx context.Context) (opItem, error) {
	args := []string{"item", "get", o.Item, "--format", "json"}
	if o.Vault != "" {
		args = append(args, "--vault", o.Vault)
	}
	if o.Account != "" {
		args = append(args, "--account", o.Account)
	}
	out, err := runOp(ctx, args...)
	if err != nil {
		return opItem{}, err
	}
	var item struct {
		Fields []struct {
			Type, Purpose, Label, Value string
		} `json:"fields"`
		URLs []struct {
			Primary bool   `json:"primary"`
			Href    string `json:"href"`
		} `json:"urls"`
	}
	if err := json.Unmarshal(out, &item); err != nil {
		return opItem{}, errors.New("op's answer isn't an item (JSON)")
	}
	var it opItem
	for _, f := range item.Fields {
		switch {
		case f.Purpose == "USERNAME" && it.User == "":
			it.User = f.Value
		case f.Purpose == "PASSWORD" && it.Password == "":
			it.Password = f.Value
		case f.Type == "OTP" && it.TOTP == "":
			it.TOTP = f.Value
		}
	}
	for _, u := range item.URLs {
		if u.Primary || it.URL == "" {
			it.URL = u.Href
		}
	}
	return it, nil
}

// readOp reads one secret by reference (op://Vault/Item/field).
func readOp(ctx context.Context, ref string) (string, error) {
	if !strings.HasPrefix(ref, "op://") {
		return "", fmt.Errorf("%q is not a 1Password secret reference (op://vault/item/field)", ref)
	}
	out, err := runOp(ctx, "read", "--no-newline", ref)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// resolveOnePassword fills in the account's credentials from its 1Password
// item, once: what the configuration gives itself wins.
func (a *Account) resolveOnePassword(ctx context.Context) error {
	if a.Form != nil && a.Form.OnePassword != nil && !a.Form.resolved {
		it, err := a.Form.OnePassword.fetch(ctx)
		if err != nil {
			return fmt.Errorf("1password item %s: %w", a.Form.OnePassword, err)
		}
		if a.Form.User == "" {
			a.Form.User = it.User
		}
		if !a.Form.Password.IsSet() && it.Password != "" {
			a.Form.Password = NewSecret(it.Password)
		}
		if a.Form.TOTP == nil && it.TOTP != "" {
			s := NewSecret(it.TOTP)
			a.Form.TOTP = &s
		}
		a.Form.itemURL = it.URL
		a.Form.resolved = true
	}
	if sc := a.Script; sc != nil && sc.OnePassword != nil && !sc.resolved {
		it, err := sc.OnePassword.fetch(ctx)
		if err != nil {
			return fmt.Errorf("1password item %s: %w", sc.OnePassword, err)
		}
		if sc.User == "" {
			sc.User = it.User
		}
		if !sc.Password.IsSet() && it.Password != "" {
			sc.Password = NewSecret(it.Password)
		}
		if sc.TOTP == nil && it.TOTP != "" {
			t := NewSecret(it.TOTP)
			sc.TOTP = &t
		}
		sc.resolved = true
	}
	if b := a.httpAuth(); b != nil && b.OnePassword != nil && !b.resolved {
		it, err := b.OnePassword.fetch(ctx)
		if err != nil {
			return fmt.Errorf("1password item %s: %w", b.OnePassword, err)
		}
		if b.User == "" {
			b.User = it.User
		}
		if !b.Password.IsSet() && it.Password != "" {
			b.Password = NewSecret(it.Password)
		}
		b.resolved = true
	}
	return nil
}
