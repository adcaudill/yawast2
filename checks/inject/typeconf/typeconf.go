// Package typeconf detects input whose type the application never checks:
// a parameter sent as an array, where it expects a string, reaching code
// that fails on it.
package typeconf

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Check{}) }

const rule = "inject.type-confusion"

// typeErrors are what runtimes say when string code gets an array: PHP,
// Node.js, Python, and Ruby.
var typeErrors = []struct {
	lang string
	re   *regexp.Regexp
}{
	{"PHP", regexp.MustCompile(`(?i)expects parameter \d+ to be string, array given|must be of type string, array given|Array to string conversion`)},
	{"Node.js", regexp.MustCompile(`TypeError: [\w.$\[\]'"]+\.(?:trim|toLowerCase|toUpperCase|split|replace|startsWith|endsWith|includes|match|charAt|substring|padStart|localeCompare) is not a function`)},
	{"Python", regexp.MustCompile(`expected string or bytes-like object|can only concatenate str \(not "list"\) to str|unhashable type: 'list'`)},
	{"Ruby", regexp.MustCompile("no implicit conversion of Array into String|undefined method `\\w+' for \\[")},
}

// Check sends each query and form parameter as an array (name[]=value,
// which PHP, Rails, and Express's qs parse into one), and each JSON body
// field as an array of its value ([value]), and reports those
// where the response shows the runtime failing on it, as it didn't with
// the value itself: the application uses the input without checking its
// type, which can turn comparisons and lookups (an array where a token or
// a password is compared, a NoSQL query operator) against it.
type Check struct{}

func (Check) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.type",
		Name: "Type confusion",
		Description: "Sends each query and form parameter as an array (name[]=value), and each JSON field as an array " +
			"([value]), and reports those where the " +
			"response shows the runtime failing on it (PHP, Node.js, Python, Ruby type errors).",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Escalates:     []engine.Escalation{engine.FormsEscalation},
		Tags:          []string{"injection"},
		Rules:         []string{rule},
	}
}

func (Check) Run(ctx context.Context, env *engine.Env) error {
	seen := map[string]bool{}
	for _, p := range facts.InjectionPoints(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !env.AllowsPoint(p) || (p.Location != inject.LocQuery && p.Location != inject.LocForm && p.Location != inject.LocJSON) ||
			strings.HasSuffix(p.Name, "]") {
			continue
		}
		k := p.Method + " " + p.URL.Path + " " + p.Name
		if seen[k] {
			continue
		}
		seen[k] = true
		if f := test(ctx, env, p); f != nil {
			env.Emit(*f)
		}
	}
	return nil
}

// typeError names the runtime whose type error a body shows, and the
// error.
func typeError(body []byte) (string, string) {
	for _, t := range typeErrors {
		if m := t.re.Find(body); m != nil {
			return t.lang, string(m)
		}
	}
	return "", ""
}

// asArray is the request with the parameter renamed name[] (a JSON
// field: the value in an array).
func asArray(ctx context.Context, req *http.Request, p inject.Point, value string) (*http.Request, error) {
	switch p.Location {
	case inject.LocJSON:
		return p.JSONValue(ctx, []any{value})
	case inject.LocQuery:
		q := req.URL.Query()
		v := q[p.Name]
		q.Del(p.Name)
		q[p.Name+"[]"] = v
		req.URL.RawQuery = q.Encode()
		return req, nil
	default:
		if err := req.ParseForm(); err != nil {
			return nil, err
		}
		f := req.PostForm
		v := f[p.Name]
		f.Del(p.Name)
		f[p.Name+"[]"] = v
		body := f.Encode()
		out := req.Clone(req.Context())
		out.Body = io.NopCloser(strings.NewReader(body))
		out.ContentLength = int64(len(body))
		out.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(body)), nil }
		out.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		out.Header.Del("Content-Length")
		return out, nil
	}
}

func test(ctx context.Context, env *engine.Env, p inject.Point) *finding.Finding {
	value := p.Value
	if value == "" {
		value = inject.Letters(6)
	}
	base, err := p.Build(ctx, value, inject.Replace)
	if err != nil {
		return nil
	}
	plain, err := env.HTTP.Do(base)
	if err != nil {
		return nil
	}
	if lang, _ := typeError(plain.Body); lang != "" {
		return nil // fails already: something else
	}
	req, err := p.Build(ctx, value, inject.Replace)
	if err != nil {
		return nil
	}
	if req, err = asArray(ctx, req, p, value); err != nil {
		return nil
	}
	ex, err := env.HTTP.Do(req)
	if err != nil {
		return nil
	}
	lang, msg := typeError(ex.Body)
	if lang == "" {
		return nil
	}
	ev := ex.Evidence()
	ev.Payload = url.QueryEscape(p.Name+"[]") + "=" + url.QueryEscape(value)
	if p.Location == inject.LocJSON {
		b, _ := json.Marshal([]string{value})
		ev.Payload = p.Name + ": " + string(b)
	}
	ev.Highlight = msg
	ev.Data = map[string]string{"runtime": lang, "error": msg}
	return &finding.Finding{RuleID: rule, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: p.URL.String(), Method: p.Method, Parameter: p.Name, ParameterIn: string(p.Location)},
		Evidence: ev}
}
