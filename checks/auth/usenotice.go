package auth

import (
	"context"
	"regexp"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

const ruleUseNotificationMissing = "auth.use-notification.missing"

func init() { engine.Register(UseNotification{}) }

// useNotice matches the language of a system use notification (NIST SP
// 800-53 AC-8): authorized use, consent to monitoring, a government system.
var useNotice = regexp.MustCompile(`(?i)\b(?:un)?authori[sz]ed (?:use|users?|access)\b|consent(?:s)? to (?:the )?monitoring|` +
	`subject to (?:monitoring|audit)|monitored,? (?:and |or )?(?:recorded|audited)|u\.?s\.? government|` +
	`government information system|system use notification|for official use only|` +
	`by (?:using|accessing|logging (?:in|on) to) this (?:information )?system`)

// tagText strips markup, roughly, for the notice search.
var tagText = regexp.MustCompile(`(?s)<script.*?</script>|<style.*?</style>|<[^>]+>`)

// UseNotification, under --compliance nist-800-53 only, looks for a system
// use notification (AC-8) on the site's sign-in pages, or before them on
// the root page (a click-through consent screen): the notice federal
// systems must show before granting access. Other sites have no such
// obligation, so it says nothing for other schemes.
type UseNotification struct{}

func (UseNotification) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.use-notification",
		Name: "System use notification",
		Description: "With --compliance nist-800-53, reports sign-in pages without a system use notification (authorized " +
			"use, consent to monitoring) on them or on the root page.",
		Phase:         engine.PhaseFinal,
		Intrusiveness: engine.Passive,
		Tags:          []string{"auth"},
		Rules:         []string{ruleUseNotificationMissing},
	}
}

func (UseNotification) Run(ctx context.Context, env *engine.Env) error {
	if env.Settings.Compliance != "nist-800-53" {
		return nil
	}
	bodies := map[string][]byte{}
	for _, ex := range engine.Slice(env.KB, facts.Pages) {
		if ex != nil && ex.Request != nil {
			bodies[ex.Request.URL.String()] = ex.Body
		}
	}
	if root, ok := engine.Get(env.KB, facts.Root); ok && root != nil && hasNotice(root.Body) {
		return nil // a consent screen before everything
	}
	var pages []string
	seen := map[string]bool{}
	for _, f := range engine.Slice(env.KB, facts.Forms) {
		if f.Page == nil || !signInForm(f.Form) || seen[f.Page.String()] {
			continue
		}
		page := f.Page.String()
		seen[page] = true
		body, ok := bodies[page]
		if !ok {
			ex, err := env.HTTP.Get(ctx, page)
			if err != nil {
				continue
			}
			body = ex.Body
		}
		if hasNotice(body) {
			return nil
		}
		pages = append(pages, page)
	}
	if len(pages) == 0 {
		return nil // no sign-in page found
	}
	sort.Strings(pages)
	env.Emit(finding.Finding{RuleID: ruleUseNotificationMissing, Confidence: finding.ConfidenceTentative,
		Location: finding.Location{URL: pages[0]},
		Evidence: finding.Evidence{Data: map[string]string{
			"sign_in_pages": strings.Join(pages, ", "),
			"how":           "no notice language (authorized use, consent to monitoring, a government information system) on these pages or the root page",
		}}})
	return nil
}

// signInForm reports a form with one password field that isn't a new
// password (registration and password changes have more, or new-password).
func signInForm(f htmlx.Form) bool {
	n := 0
	for _, fld := range f.Fields {
		if fld.Type != "password" || decoyField.MatchString(fld.Name) {
			continue
		}
		if strings.Contains(fld.Autocomplete, "new-password") {
			return false
		}
		n++
	}
	return n == 1
}

func hasNotice(body []byte) bool { return useNotice.Match(tagText.ReplaceAll(body, []byte(" "))) }
