package scan

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/spf13/pflag"
)

// Values are option settings by name. Options not set take their default.
type Values map[string]any

// Merge returns v with over's settings applied on top.
func (v Values) Merge(over Values) Values {
	out := Values{}
	for k, x := range v {
		out[k] = x
	}
	for k, x := range over {
		out[k] = x
	}
	return out
}

func (v Values) get(name string) any {
	if x, ok := v[name]; ok {
		return x
	}
	if o, ok := Lookup(name); ok {
		return o.Default
	}
	panic("scan: unknown option " + name)
}

// String returns a String option.
func (v Values) String(name string) string { s, _ := v.get(name).(string); return s }

// Strings returns a Strings option.
func (v Values) Strings(name string) []string { s, _ := v.get(name).([]string); return s }

// Int returns an Int option.
func (v Values) Int(name string) int { n, _ := v.get(name).(int); return n }

// Float returns a Float option.
func (v Values) Float(name string) float64 { f, _ := v.get(name).(float64); return f }

// Duration returns a Duration option.
func (v Values) Duration(name string) time.Duration { d, _ := v.get(name).(time.Duration); return d }

// Bool returns a Bool option.
func (v Values) Bool(name string) bool { b, _ := v.get(name).(bool); return b }

// AddFlags registers the flags for the options of mode that the filter
// keeps (nil keeps all).
func AddFlags(f *pflag.FlagSet, mode Mode, keep func(Option) bool) {
	for _, o := range Options {
		if (mode != "" && !o.In(mode)) || (keep != nil && !keep(o)) {
			continue
		}
		switch o.Kind {
		case String:
			def, _ := o.Default.(string)
			f.StringP(o.Name, o.Short, def, o.Usage)
		case Strings:
			if o.Repeat {
				f.StringArrayP(o.Name, o.Short, nil, o.Usage)
			} else {
				f.StringSliceP(o.Name, o.Short, nil, o.Usage)
			}
		case Int:
			def, _ := o.Default.(int)
			f.IntP(o.Name, o.Short, def, o.Usage)
		case Float:
			def, _ := o.Default.(float64)
			f.Float64P(o.Name, o.Short, def, o.Usage)
		case Duration:
			def, _ := o.Default.(time.Duration)
			f.DurationP(o.Name, o.Short, def, o.Usage)
		case Bool:
			def, _ := o.Default.(bool)
			f.BoolP(o.Name, o.Short, def, o.Usage)
		}
	}
}

// FromFlags reads the options registered by AddFlags. With changedOnly,
// only flags given on the command line are read (for yawast mcp, whose
// flags are defaults that agents' settings override).
func FromFlags(f *pflag.FlagSet, changedOnly bool) (Values, error) {
	v := Values{}
	for _, o := range Options {
		fl := f.Lookup(o.Name)
		if fl == nil || (changedOnly && !fl.Changed) {
			continue
		}
		var x any
		var err error
		switch o.Kind {
		case String:
			x, err = f.GetString(o.Name)
		case Strings:
			if o.Repeat {
				x, err = f.GetStringArray(o.Name)
			} else {
				x, err = f.GetStringSlice(o.Name)
			}
		case Int:
			x, err = f.GetInt(o.Name)
		case Float:
			x, err = f.GetFloat64(o.Name)
		case Duration:
			x, err = f.GetDuration(o.Name)
		case Bool:
			x, err = f.GetBool(o.Name)
		}
		if err != nil {
			return nil, err
		}
		v[o.Name] = x
	}
	return v, v.validate()
}

// FromJSON reads options an MCP client gave for a scan in mode: JSON values
// (strings, numbers, booleans, and arrays of strings; durations as Go
// duration strings, or seconds). Only Agent options of mode are accepted.
func FromJSON(in map[string]any, mode Mode) (Values, error) {
	v := Values{}
	names := make([]string, 0, len(in))
	for k := range in {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, name := range names {
		raw := in[name]
		o, ok := Lookup(name)
		switch {
		case !ok || o.Access == CLIOnly:
			return nil, fmt.Errorf("unknown option %q", name)
		case o.Access == Operator:
			return nil, fmt.Errorf("option %q is set by whoever runs yawast mcp (on its command line), not per scan", name)
		case !o.In(mode):
			return nil, fmt.Errorf("option %q does not apply to %s scans", name, mode)
		}
		x, err := convert(o, raw)
		if err != nil {
			return nil, fmt.Errorf("option %q: %w", name, err)
		}
		v[name] = x
	}
	return v, v.validate()
}

func convert(o Option, raw any) (any, error) {
	switch o.Kind {
	case String:
		if s, ok := raw.(string); ok {
			return s, nil
		}
		return nil, fmt.Errorf("want a string")
	case Strings:
		switch r := raw.(type) {
		case string:
			return []string{r}, nil
		case []string:
			return r, nil
		case []any:
			out := make([]string, 0, len(r))
			for _, e := range r {
				s, ok := e.(string)
				if !ok {
					return nil, fmt.Errorf("want an array of strings")
				}
				out = append(out, s)
			}
			return out, nil
		}
		return nil, fmt.Errorf("want an array of strings")
	case Int:
		if f, ok := number(raw); ok && f == math.Trunc(f) {
			return int(f), nil
		}
		return nil, fmt.Errorf("want an integer")
	case Float:
		if f, ok := number(raw); ok {
			return f, nil
		}
		return nil, fmt.Errorf("want a number")
	case Duration:
		if s, ok := raw.(string); ok {
			d, err := time.ParseDuration(s)
			if err != nil {
				return nil, fmt.Errorf("want a duration such as \"30s\" or \"5m\"")
			}
			return d, nil
		}
		if f, ok := number(raw); ok {
			return time.Duration(f * float64(time.Second)), nil
		}
		return nil, fmt.Errorf("want a duration such as \"30s\" or \"5m\"")
	case Bool:
		if b, ok := raw.(bool); ok {
			return b, nil
		}
		return nil, fmt.Errorf("want true or false")
	}
	return nil, fmt.Errorf("unsupported option type")
}

func number(raw any) (float64, bool) {
	switch n := raw.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case interface{ Float64() (float64, error) }: // json.Number
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}

// validate checks enumerated values.
func (v Values) validate() error {
	for name, x := range v {
		o, _ := Lookup(name)
		if s, ok := x.(string); ok && len(o.Enum) > 0 && s != "" && !slices.Contains(o.Enum, s) {
			return fmt.Errorf("--%s must be %s, not %q", name, orList(o.Enum), s)
		}
	}
	return nil
}

func orList(s []string) string {
	switch len(s) {
	case 0, 1:
		return strings.Join(s, "")
	case 2:
		return s[0] + " or " + s[1]
	}
	return strings.Join(s[:len(s)-1], ", ") + ", or " + s[len(s)-1]
}
