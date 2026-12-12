package cli

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/spf13/pflag"
	"go.yaml.in/yaml/v3"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/triage"
)

// envRef is a ${NAME} reference in a configuration value.
var envRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// fileConfig is what a configuration file gives besides flag values.
type fileConfig struct {
	target  string
	ignores []triage.Ignore
	auth    *auth.Config // the accounts to sign in as
}

// applyConfig reads a configuration file (YAML) and sets the flags it
// names, except those given on the command line, which win. Its keys are
// the command's flag names ("level", "fail-on", "exclude-url", "header",
// ...), plus "target" (used when the command line gives none), "ignore"
// (ignore rules), and "auth" (the accounts to sign in as; see
// internal/auth). ${NAME} in a value is replaced by the
// environment variable NAME, which must be set, so secrets stay out of the
// file.
func applyConfig(f *pflag.FlagSet, path string) (*fileConfig, error) {
	b, err := os.ReadFile(path) //nolint:gosec // a file the user names
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var missing []string
	doc, _ = expand(doc, &missing).(map[string]any)
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, fmt.Errorf("%s: environment variables not set: %s", path, strings.Join(missing, ", "))
	}
	cfg := &fileConfig{}
	keys := make([]string, 0, len(doc))
	for k := range doc {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		val := doc[key]
		switch key {
		case "target":
			s, ok := val.(string)
			if !ok {
				return nil, fmt.Errorf("%s: target must be a string", path)
			}
			cfg.target = s
			continue
		case "ignore":
			raw, _ := yaml.Marshal(val)
			if err := yaml.Unmarshal(raw, &cfg.ignores); err != nil {
				return nil, fmt.Errorf("%s: ignore: %w", path, err)
			}
			continue
		case "auth":
			a, err := auth.ParseValue(val)
			if err != nil {
				return nil, fmt.Errorf("%s: auth: %w", path, err)
			}
			cfg.auth = a
			continue
		case "config":
			return nil, fmt.Errorf("%s: a configuration file cannot name another", path)
		}
		fl := f.Lookup(key)
		if fl == nil {
			return nil, fmt.Errorf("%s: unknown setting %q (not an option of this command)", path, key)
		}
		if fl.Changed {
			continue // the command line wins
		}
		if err := setFlag(f, fl, val); err != nil {
			return nil, fmt.Errorf("%s: %s: %w", path, key, err)
		}
	}
	return cfg, nil
}

// setFlag sets a flag from a YAML value: a scalar, or a list for list
// flags (each element whole, even with commas in it).
func setFlag(f *pflag.FlagSet, fl *pflag.Flag, val any) error {
	list, isList := val.([]any)
	if !isList {
		return f.Set(fl.Name, fmt.Sprint(val))
	}
	slice := fl.Value.Type() == "stringSlice"
	if !slice && fl.Value.Type() != "stringArray" {
		return fmt.Errorf("takes one value, not a list")
	}
	for _, el := range list {
		s := fmt.Sprint(el)
		if slice { // parsed as CSV: quote the element to keep it whole
			s = `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
		}
		if err := f.Set(fl.Name, s); err != nil {
			return err
		}
	}
	return nil
}

// expand replaces ${NAME} references in every string of v, recording
// unset variables in missing.
func expand(v any, missing *[]string) any {
	switch x := v.(type) {
	case string:
		return envRef.ReplaceAllStringFunc(x, func(m string) string {
			name := envRef.FindStringSubmatch(m)[1]
			val, ok := os.LookupEnv(name)
			if !ok {
				*missing = append(*missing, name)
			}
			return val
		})
	case []any:
		for i := range x {
			x[i] = expand(x[i], missing)
		}
		return x
	case map[string]any:
		for k := range x {
			x[k] = expand(x[k], missing)
		}
		return x
	}
	return v
}
