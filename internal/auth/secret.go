package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"go.yaml.in/yaml/v3"
)

// redacted is how a secret prints.
const redacted = "[redacted]"

// Secret is a credential: a password, token, or key. Its value never
// prints, logs, or serializes (String, slog, JSON, and YAML all give
// [redacted]); Value is the only way to read it.
//
// In a configuration file it is written as a string (which may hold
// ${NAME} references to environment variables, expanded when the file is
// read), or as a mapping that names where to read it:
//
//	password: {env: ALICE_PASSWORD}
//	password: {file: /run/secrets/alice}   # Docker and Kubernetes secrets
//	password: {op: "op://Work/Gitea admin/password"}   # 1Password (op read)
//
// A file's trailing newline is removed.
type Secret struct {
	v   string
	set bool
}

// NewSecret returns a secret holding v.
func NewSecret(v string) Secret { return Secret{v: v, set: true} }

// Value returns the secret.
func (s Secret) Value() string { return s.v }

// IsSet reports whether the secret was given (it may be empty: a password
// that is the empty string).
func (s Secret) IsSet() bool { return s.set }

func (s Secret) String() string { return redacted }

// GoString keeps %#v from printing the value.
func (s Secret) GoString() string { return "auth.Secret{" + redacted + "}" }

// LogValue keeps slog from logging the value.
func (s Secret) LogValue() slog.Value { return slog.StringValue(redacted) }

func (s Secret) MarshalJSON() ([]byte, error) { return json.Marshal(redacted) }

func (s Secret) MarshalYAML() (any, error) { return redacted, nil }

// UnmarshalYAML reads a string, or a mapping with env or file.
func (s *Secret) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		if n.Tag == "!!null" {
			return errors.New("a secret is empty (write \"\" for an empty one)")
		}
		*s = NewSecret(n.Value)
		return nil
	case yaml.MappingNode:
		var src struct {
			Env  string `yaml:"env"`
			File string `yaml:"file"`
			Op   string `yaml:"op"`
		}
		if err := n.Decode(&src); err != nil {
			return err
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			if k := n.Content[i].Value; k != "env" && k != "file" && k != "op" {
				return fmt.Errorf("a secret is a string, {env: NAME}, {file: PATH}, or {op: op://vault/item/field}, not %q", k)
			}
		}
		given := 0
		for _, v := range []string{src.Env, src.File, src.Op} {
			if v != "" {
				given++
			}
		}
		switch {
		case given != 1:
			return errors.New("a secret is a string, {env: NAME}, {file: PATH}, or {op: op://vault/item/field}")
		case src.Op != "":
			v, err := readOp(context.Background(), src.Op)
			if err != nil {
				return fmt.Errorf("1Password secret %s: %w", src.Op, err)
			}
			*s = NewSecret(v)
		case src.Env != "":
			v, ok := os.LookupEnv(src.Env)
			if !ok {
				return fmt.Errorf("environment variable %s is not set", src.Env)
			}
			*s = NewSecret(v)
		default:
			b, err := os.ReadFile(src.File)
			if err != nil {
				return fmt.Errorf("reading the secret: %w", err)
			}
			*s = NewSecret(strings.TrimRight(string(b), "\r\n"))
		}
		return nil
	}
	return errors.New("a secret is a string, {env: NAME}, or {file: PATH}")
}
