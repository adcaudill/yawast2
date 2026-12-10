package web

import (
	"context"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(CSRF{}) }

const ruleCSRF = "http.csrf.missing-token"

var (
	// csrfField recognizes anti-CSRF token fields by name.
	csrfField = regexp.MustCompile(`(?i)csrf|xsrf|token|nonce|authenticity|__requestverificationtoken|form_key|_wpnonce`)
	// tokenValue recognizes values that look like tokens, whatever the name.
	tokenValue = regexp.MustCompile(`^[A-Za-z0-9+/=_.:-]{16,}$`)
)

// CSRF reports POST forms without an anti-CSRF token, when the site's
// session cookies do not stop cross-site requests: a session-like cookie is
// set without SameSite=Lax or Strict (browsers other than Chrome do not
// default to Lax). A form has a token when it has a hidden field named
// like one, or a hidden field with a long random-looking value. Sign-in
// forms and search boxes are left out. It is reported once for the site,
// listing the forms.
type CSRF struct{}

func (CSRF) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.csrf",
		Name: "Cross-site request forgery",
		Description: "Reports POST forms without an anti-CSRF token when the site's session cookies are sent " +
			"on cross-site requests (no SameSite=Lax or Strict).",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Passive,
		Tags:          []string{"csrf", "forms"},
		Rules:         []string{ruleCSRF},
	}
}

func (CSRF) Run(_ context.Context, env *engine.Env) error {
	unprotected := map[string]bool{}
	for _, ex := range pages(env) {
		for _, raw := range ex.Response.Header.Values("Set-Cookie") {
			c, err := http.ParseSetCookie(raw)
			if err != nil || !sessionCookie.MatchString(c.Name) {
				continue
			}
			if c.SameSite != http.SameSiteLaxMode && c.SameSite != http.SameSiteStrictMode {
				unprotected[c.Name] = true
			}
		}
	}
	// The signed-in session's cookies, as the browser holds them (one a
	// script set has no Set-Cookie to read).
	if s, ok := engine.Get(env.KB, facts.Session); ok {
		for name, ss := range s.SameSite {
			if ss != "Lax" && ss != "Strict" && sessionCookie.MatchString(name) {
				unprotected[name] = true
			}
		}
	}
	if len(unprotected) == 0 {
		return nil
	}
	cookies := make([]string, 0, len(unprotected))
	for n := range unprotected {
		cookies = append(cookies, n)
	}
	sort.Strings(cookies)

	seen := map[string]bool{}
	var actions []string
	var first *facts.Form
	for _, f := range engine.Slice(env.KB, facts.Forms) {
		form := f.Form
		if form.Method != http.MethodPost || form.Action == nil || !strings.EqualFold(form.Action.Host, env.Target.Host) {
			continue
		}
		key := form.Action.Scheme + "://" + form.Action.Host + form.Action.Path
		if seen[key] || hasCSRFToken(form.Fields) || !changesState(form.Fields) {
			continue
		}
		seen[key] = true
		actions = append(actions, form.Action.Path)
		if first == nil {
			f := f
			first = &f
		}
	}
	if first == nil {
		return nil
	}
	var fields []string
	for _, fld := range first.Form.Fields {
		if fld.Name != "" {
			fields = append(fields, fld.Name)
		}
	}
	env.Emit(finding.Finding{
		RuleID: ruleCSRF, Confidence: finding.ConfidenceTentative,
		Location: finding.Location{URL: first.Form.Action.String(), Method: http.MethodPost},
		Evidence: finding.Evidence{Data: map[string]string{
			"page": first.Page.String(), "fields": strings.Join(fields, ", "), "session_cookies": strings.Join(cookies, ", "),
			"forms": strconv.Itoa(len(actions)), "actions": strings.Join(actions[:min(10, len(actions))], ", "),
		}},
	})
	return nil
}

// searchField recognizes search boxes, whose forms change nothing.
var searchField = regexp.MustCompile(`(?i)^(?:q|query|search|s|keywords?|term)$`)

// changesState reports whether a form looks like it changes something:
// not a sign-in form (a password field: login CSRF is a lesser problem,
// left out to keep the report useful), and not a search box alone.
func changesState(fields []htmlx.Field) bool {
	visible := 0
	for _, f := range fields {
		switch {
		case f.Type == "password":
			return false
		case f.Type == "hidden" || f.Type == "submit" || f.Type == "button" || f.Name == "":
		case searchField.MatchString(f.Name):
		default:
			visible++
		}
	}
	return visible > 0
}

func hasCSRFToken(fields []htmlx.Field) bool {
	for _, f := range fields {
		if f.Type != "hidden" {
			continue
		}
		if csrfField.MatchString(f.Name) || tokenValue.MatchString(f.Value) {
			return true
		}
	}
	return false
}
