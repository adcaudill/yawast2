package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(PasswordReturned{}) }

const rulePasswordReturned = "auth.password-returned"

// minReturnedPassword is the shortest sign-in password looked for: shorter
// ones turn up in pages by chance.
const minReturnedPassword = 6

// PasswordReturned finds the sign-in password (--login-password) in
// responses after signing in: a profile page that shows it, a form that
// fills it in (value="..."), an API that returns it. The application keeps
// it where it can be read back, rather than as a hash, and anyone who sees
// the page (over a shoulder, in a cache, in a browser's history) has it.
// Responses to requests that carried the password themselves (an echo)
// aren't counted; it's looked for as is, HTML-escaped, and JSON-escaped.
// A password of letters only, which may be a word pages use anyway, counts
// only where it stands as a value (an input's, a JSON string, an element's
// whole text). The evidence never shows it. No requests of its own.
type PasswordReturned struct{}

func (PasswordReturned) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.password-returned",
		Name: "Password returned in a later response",
		Description: "Finds the sign-in password in the pages and API responses of a signed-in scan, where the " +
			"application shows or fills it in rather than keeping a hash. No requests of its own.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Passive,
		Tags:          []string{"authentication", "disclosure"},
		Rules:         []string{rulePasswordReturned},
	}
}

func (PasswordReturned) Run(_ context.Context, env *engine.Env) error {
	pw := env.Settings.Auth.Primary().Password()
	if len(pw) < minReturnedPassword {
		return nil
	}
	forms := passwordForms(pw)
	// A password of letters only may be a word pages use anyway (a lab's
	// "password"): it counts only where it stands as a value.
	word := letters.MatchString(pw)

	var sources []*httpx.Exchange
	seen := map[*httpx.Exchange]bool{}
	add := func(exs ...*httpx.Exchange) {
		for _, ex := range exs {
			if ex != nil && !seen[ex] {
				seen[ex] = true
				sources = append(sources, ex)
			}
		}
	}
	add(facts.SortedPages(env.KB)...)
	add(engine.Slice(env.KB, facts.ErrorPages)...)
	if env.HTTP != nil {
		var more []*httpx.Exchange
		more = append(more, env.HTTP.ServerErrors()...)
		more = append(more, env.HTTP.Redirects()...)
		sort.SliceStable(more, func(i, j int) bool { return more[i].Request.URL.String() < more[j].Request.URL.String() })
		add(more...)
	}

	reported := map[string]bool{}
	for _, ex := range sources {
		key := ex.Request.Method + " " + ex.Request.URL.Scheme + "://" + ex.Request.URL.Host + ex.Request.URL.Path
		if reported[key] || carries(ex, forms) {
			continue
		}
		form, how := "", ""
		for _, f := range forms {
			if bytes.Contains(ex.Body, []byte(f.text)) && (!word || asValue(ex.Body, f.text)) {
				form, how = f.text, f.how
				break
			}
		}
		if form == "" {
			continue
		}
		reported[key] = true
		ev := ex.Evidence()
		// The password is a secret of the session, redacted from evidence
		// as is; an escaped form isn't, so it's redacted here.
		for _, f := range forms {
			if ev.Response != nil {
				ev.Response.Body = strings.ReplaceAll(ev.Response.Body, f.text, "[redacted]")
			}
			if ev.Request != nil {
				ev.Request.Body = strings.ReplaceAll(ev.Request.Body, f.text, "[redacted]")
			}
		}
		ev.Highlight = "[redacted]"
		ev.Data = map[string]string{"found_as": how, "account": env.Settings.Auth.Primary().User()}
		if inputValue(ex.Body, form) {
			ev.Data["where"] = "an input's value"
		}
		env.Emit(finding.Finding{
			RuleID: rulePasswordReturned, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: ex.Request.URL.String(), Method: ex.Request.Method},
			Evidence: ev,
		})
	}
	return nil
}

// letters is a password of letters only: possibly a word.
var letters = regexp.MustCompile(`^\pL+$`)

// asValue reports whether text stands in body as a value: an attribute's
// value="...", a JSON string value, or an element's whole text. Prose that
// uses the word, and attributes such as type="password", don't count.
func asValue(body []byte, text string) bool {
	q := regexp.QuoteMeta(text)
	re := regexp.MustCompile(`\b(?i:value)\s*=\s*["']?` + q + `["'\s/>]|:\s*"` + q + `"|>\s*` + q + `\s*<`)
	return re.Match(body)
}

type passwordForm struct{ text, how string }

// passwordForms are the ways a response may hold the password.
func passwordForms(pw string) []passwordForm {
	out := []passwordForm{{pw, "as is"}}
	add := func(s, how string) {
		for _, f := range out {
			if f.text == s {
				return
			}
		}
		out = append(out, passwordForm{s, how})
	}
	// HTML escapers differ in the entities they use for quotes.
	esc := html.EscapeString(pw)
	add(esc, "HTML-escaped")
	add(strings.NewReplacer("&#34;", "&quot;", "&#39;", "&#x27;").Replace(esc), "HTML-escaped")
	add(strings.NewReplacer("&#34;", "&quot;", "&#39;", "&#039;").Replace(esc), "HTML-escaped")
	// JSON encoders differ in escaping <, >, and & (Go's does, most don't).
	for _, escapeHTML := range []bool{false, true} {
		var b strings.Builder
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(escapeHTML)
		if enc.Encode(pw) == nil {
			j := strings.TrimSuffix(b.String(), "\n")
			add(j[1:len(j)-1], "JSON-escaped")
		}
	}
	return out
}

// carries reports whether the request held the password (any form, or
// URL-encoded): its response may only echo what was sent.
func carries(ex *httpx.Exchange, forms []passwordForm) bool {
	req := ex.Request.URL.String() + "\n" + string(ex.RequestBody)
	for _, f := range forms {
		if strings.Contains(req, f.text) || strings.Contains(req, url.QueryEscape(f.text)) {
			return true
		}
	}
	return false
}

// inputValue reports whether text appears as an attribute value (an
// input that's filled in with the password).
func inputValue(body []byte, text string) bool {
	return bytes.Contains(body, []byte(`value="`+text+`"`)) || bytes.Contains(body, []byte(`value='`+text+`'`))
}
