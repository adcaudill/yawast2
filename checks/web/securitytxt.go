package web

import (
	"context"
	"net/url"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(SecurityTxt{}) }

const (
	ruleSecurityTxtMissing = "http.security-txt.missing"
	ruleSecurityTxtExpired = "http.security-txt.expired"
	ruleSecurityTxtInvalid = "http.security-txt.invalid"
)

// SecurityTxt checks for a security.txt file (RFC 9116), which tells
// researchers how to report vulnerabilities: at /.well-known/security.txt,
// or the legacy /security.txt. A file must be text and have a Contact
// field; an Expires field is required too, and a date in the past means
// the contact information may be stale.
type SecurityTxt struct{}

func (SecurityTxt) Meta() engine.Meta {
	return engine.Meta{
		ID:            "http.security-txt",
		Name:          "security.txt",
		Description:   "Checks for a security.txt file (RFC 9116) with Contact and an Expires date in the future.",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Passive,
		Tags:          []string{"policy", "deployment"},
		Rules:         []string{ruleSecurityTxtMissing, ruleSecurityTxtExpired, ruleSecurityTxtInvalid},
	}
}

// securityTxtNow is the clock, which tests replace.
var securityTxtNow = time.Now

func (SecurityTxt) Run(ctx context.Context, env *engine.Env) error {
	var found *httpx.Exchange
	for _, p := range []string{"/.well-known/security.txt", "/security.txt"} {
		ex, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: p}).String())
		if err != nil || ex.Response.StatusCode != 200 ||
			!strings.HasPrefix(strings.ToLower(ex.Response.Header.Get("Content-Type")), "text/plain") {
			continue
		}
		found = ex
		break
	}
	if found == nil {
		u := env.Target.ResolveReference(&url.URL{Path: "/.well-known/security.txt"})
		env.Emit(finding.Finding{RuleID: ruleSecurityTxtMissing, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: u.String(), Method: "GET"}})
		return nil
	}
	fields := map[string][]string{}
	for _, line := range strings.Split(string(found.Body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, v, ok := strings.Cut(line, ":"); ok {
			k = strings.ToLower(strings.TrimSpace(k))
			fields[k] = append(fields[k], strings.TrimSpace(v))
		}
	}
	emit := func(rule string, data map[string]string) {
		ev := found.Evidence()
		ev.Data = data
		env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain, Location: location(found), Evidence: ev})
	}
	var missing []string
	for _, f := range []string{"contact", "expires"} {
		if len(fields[f]) == 0 {
			missing = append(missing, strings.ToUpper(f[:1])+f[1:])
		}
	}
	if len(missing) > 0 {
		emit(ruleSecurityTxtInvalid, map[string]string{"missing": strings.Join(missing, ", ")})
	}
	if exp := fields["expires"]; len(exp) > 0 {
		if t, err := time.Parse(time.RFC3339, exp[0]); err == nil && t.Before(securityTxtNow()) {
			emit(ruleSecurityTxtExpired, map[string]string{"expires": exp[0]})
		} else if err != nil {
			emit(ruleSecurityTxtInvalid, map[string]string{"expires": exp[0], "problem": "Expires is not an RFC 3339 date"})
		}
	}
	return nil
}
