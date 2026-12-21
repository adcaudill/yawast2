package auth

import (
	"context"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(PasswordChange{}) }

const (
	rulePasswordChangeNoCurrent = "auth.password-change.no-current"
	rulePasswordChangeMissing   = "auth.password-change.missing"
	ruleEmailChangeNoReauth     = "auth.email-change.no-reauth"
)

// PasswordChange finds password change forms that don't ask for the
// current password, from the forms the scan has seen: no requests of its
// own. A form that sets a new password (a new and a confirming field, or
// one marked new-password) for the signed-in account, with no field for
// the current one, likely changes it without proof the person knows it.
//
// Forms that rightly don't ask are left out: registration (no account
// yet), and one-time flows the person reached with proof of another kind,
// a reset link's token (in the URL, a hidden field, or a reset path the
// token was traded for: Django's .../reset/key/...-set-password/), an
// invitation, or a sign-in flow's forced update (Keycloak's
// login-actions/required-action?session_code=...).
//
// Checked against real applications' pages (testdata/passwordchange):
// WordPress's profile and Joomla's profile editor ask for no current
// password; Gitea, Django allauth, Devise, and Moodle do; Devise's and
// allauth's reset forms, Keycloak's forced update, and the registrations
// are left out.
type PasswordChange struct{}

func (PasswordChange) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.password-change",
		Name: "Password change without the current password",
		Description: "Finds forms that set a new password for the signed-in account with no field for the current " +
			"one, from the forms the scan has seen (no requests of its own); registration and reset, invitation, and " +
			"forced-update flows are left out.",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Passive,
		Tags:          []string{"authentication", "forms"},
		Rules:         []string{rulePasswordChangeNoCurrent, rulePasswordChangeMissing, ruleEmailChangeNoReauth},
	}
}

func (PasswordChange) Run(_ context.Context, env *engine.Env) error {
	seen := map[string]bool{}
	pages := map[string]*httpx.Exchange{}
	for _, ex := range facts.SortedPages(env.KB) {
		pages[ex.Request.URL.String()] = ex
	}
	_, signedIn := engine.Get(env.KB, facts.Session)
	email := accountEmail(env)
	changeForm := false
	for _, f := range engine.Slice(env.KB, facts.Forms) {
		if f.Form.Action == nil {
			continue
		}
		changeForm = changeForm || isChangeForm(f.Page, f.Form)
		if signedIn && email != "" {
			emailChange(env, f, email, pages, seen)
		}
		key := f.Form.Method + " " + f.Form.Action.Scheme + "://" + f.Form.Action.Host + f.Form.Action.Path
		if seen[key] {
			continue
		}
		c := classifyPasswordForm(f.Page, f.Form)
		if !c.flag {
			continue
		}
		// The administration's forms set other accounts' passwords.
		if _, ok := facts.InAdminArea(env, "POST", f.Page); ok {
			continue
		}
		seen[key] = true
		var ev finding.Evidence
		if ex := pages[f.Page.String()]; ex != nil {
			ev = ex.Evidence()
		}
		ev.Highlight = c.highlight
		ev.Data = map[string]string{
			"form_action":     f.Form.Action.String(),
			"password_fields": strings.Join(c.fields, ", "),
			"why":             c.why,
		}
		env.Emit(finding.Finding{
			RuleID: rulePasswordChangeNoCurrent, Confidence: finding.ConfidenceTentative,
			Location: finding.Location{URL: f.Page.String(), Method: f.Form.Method},
			Key:      f.Form.Action.Path,
			Evidence: ev,
		})
	}
	// A signed-in scan that saw no way to change the password: one may be
	// behind a page the crawl didn't reach, hence tentative.
	if signedIn && !changeForm {
		env.Emit(finding.Finding{RuleID: rulePasswordChangeMissing, Confidence: finding.ConfidenceTentative,
			Location: finding.Location{URL: env.Target.String()}, Key: "missing",
			Evidence: finding.Evidence{Data: map[string]string{
				"how": "the signed-in crawl found no form that sets a new password (other than registration and reset)"}}})
	}
	return nil
}

// isChangeForm reports a form that sets a new password for an account
// that has one: a new password and its confirmation (with or without the
// current one), not registration or a one-time flow.
func isChangeForm(page *url.URL, form htmlx.Form) bool {
	var pws []htmlx.Field
	for _, f := range form.Fields {
		if (f.Type == "password" || strings.Contains(f.Autocomplete, "new-password")) && !decoyField.MatchString(f.Name) {
			pws = append(pws, f)
		}
	}
	if len(pws) < 2 || len(pws) > 3 || !slices.ContainsFunc(pws, isConfirm) {
		return false
	}
	if !slices.ContainsFunc(pws, func(f htmlx.Field) bool {
		return strings.Contains(f.Autocomplete, "new-password") || newPassword.MatchString(fieldText(f))
	}) {
		return false
	}
	text := strings.Join(form.Labels, " ") + " " + form.Action.Path
	if page != nil {
		text += " " + page.Path
	}
	return !registration.MatchString(text) && (page == nil || !oneTimeFlow.MatchString(page.Path+"?"+page.RawQuery))
}

// accountEmail is the scan's account's email address, lower case, or "".
func accountEmail(env *engine.Env) string {
	if env.Settings.Auth == nil {
		return ""
	}
	a := env.Settings.Auth.Primary()
	if a == nil {
		return ""
	}
	for _, v := range []string{a.EmailOf(), a.User()} {
		if v = strings.ToLower(strings.TrimSpace(v)); strings.Contains(v, "@") {
			return v
		}
	}
	return ""
}

// emailChange reports a form on the account's own settings that changes
// its email address (the field holds the account's address) without a
// password field: no re-authentication before changing what account
// recovery goes to (ASVS V7.5.1).
func emailChange(env *engine.Env, f facts.Form, email string, pages map[string]*httpx.Exchange, seen map[string]bool) {
	var field string
	for _, fl := range f.Form.Fields {
		if fl.Type == "password" || strings.Contains(fl.Autocomplete, "password") {
			return // it asks for a password
		}
		if (fl.Type == "email" || strings.Contains(strings.ToLower(fl.Name), "email")) && strings.EqualFold(strings.TrimSpace(fl.Value), email) {
			field = fl.Name
		}
	}
	if field == "" || f.Form.Method == "GET" {
		return
	}
	if _, ok := facts.InAdminArea(env, "POST", f.Page); ok {
		return // the administration edits other accounts
	}
	key := ruleEmailChangeNoReauth + "|" + f.Form.Action.Path
	if seen[key] {
		return
	}
	seen[key] = true
	var ev finding.Evidence
	if ex := pages[f.Page.String()]; ex != nil {
		ev = ex.Evidence()
	}
	ev.Highlight = field
	ev.Data = map[string]string{"form_action": f.Form.Action.String(), "email_field": field,
		"how": "the form holds the account's email address, and asks for no password"}
	env.Emit(finding.Finding{RuleID: ruleEmailChangeNoReauth, Confidence: finding.ConfidenceTentative,
		Location: finding.Location{URL: f.Page.String(), Method: f.Form.Method}, Key: f.Form.Action.Path, Evidence: ev})
}

var (
	// explicitlyNew names or labels a field for the new password as such.
	explicitlyNew = regexp.MustCompile(`(?i)(?:^|[^a-z])new|new(?:[^a-z]|$)`)
	// currentPassword names or labels a field for the current password.
	currentPassword = regexp.MustCompile(`(?i)current|(?:^|[^a-z])old|existing|present|(?:^|[^a-z])curr(?:[^a-z]|$)`)
	// newPassword names or labels a field for the new one, or for
	// confirming it.
	newPassword = regexp.MustCompile(`(?i)new|conf(?:irm)?|repeat|retype|again|verif|\bpass(?:word)?[-_ ]?[12]\b|pass[12]|password[12]`)
	// confirmField names or labels the field confirming a new password.
	confirmField = regexp.MustCompile(`(?i)conf(?:irm)?(?:[^a-z]|$)|confirm|repeat|retype|again|verif|(?:pass|password|pw|pwd)[-_ ]?2\b|2\]?$`)
	// registration is text that says a form makes an account.
	registration = regexp.MustCompile(`(?i)sign[\s_-]?up|register|registration|create (?:an |your |new )?account|join|enrol`)
	// oneTimeFlow is a path or query a reset, invitation, activation, or
	// forced-update flow is at.
	oneTimeFlow = regexp.MustCompile(`(?i)reset|forgot|recover|lost[-_]?pass|activat|invit|onboard|welcome|first[-_]?login|set[-_]?password|password[-_/]?set|login-actions|required[-_]?action|expired`)
	// oneTimeParam is a query or hidden field carrying a flow's token.
	oneTimeParam = regexp.MustCompile(`(?i)^(?:.*\[)?(?:token|reset[-_]?(?:password[-_]?)?token|key|code|session[-_]?code|hash|selector|uid|uidb\d+|signature|sig|otp|nonce[-_]?reset|t)\]?$`)
	// csrfParam is an anti-CSRF field, which isn't a flow's token.
	csrfParam = regexp.MustCompile(`(?i)csrf|xsrf|authenticity|^_token$|requestverification|__requestdigest|nonce$|_wpnonce`)
	// identityField is a field for who the account is (not a person's
	// name: a profile's empty first name says nothing).
	identityField = regexp.MustCompile(`(?i)user|email|e-mail|login`)
	// userIDParam names the account a page edits, in its query.
	userIDParam = regexp.MustCompile(`(?i)^(?:user_?id|uid|account_?id|member_?id)$`)
	// newAccount is a path that adds to a collection of accounts.
	newAccount = regexp.MustCompile(`(?i)/(?:users?|accounts?|members?|people)/(?:add|new|create)/?$`)
	// oneUser is a path to one account in a collection of them
	// (/settings/users/3, /admin/users/5/edit, /people/alice), not the
	// signed-in account's own (/users/edit, /account/password).
	oneUser    = regexp.MustCompile(`(?i)/(?:users?|members?|accounts?|people|staff|employees)/(?:[^/]+/)*?([^/]+)(?:/(?:edit|update|change))?/?$`)
	ownAccount = regexp.MustCompile(`(?i)^(?:edit|update|me|self|my|current|profile|account|settings|password|security|new|create|add)$`)
	// managementField sets what only an administrator sets for an account:
	// its roles, groups, permissions, or status.
	managementField = regexp.MustCompile(`(?i)\brole|roles?\[|^roles?$|group|permission|is[-_]?admin|^admin$|\[admin\]|status|active|locked|suspend|ban`)
	// decoy fields keep browsers from autofilling the real ones (Gitea's
	// _autofill_dummy_password).
	decoyField = regexp.MustCompile(`(?i)dummy|decoy|honeypot|fake`)
)

// passwordClass is what classifyPasswordForm decided.
type passwordClass struct {
	flag      bool
	why       string
	fields    []string
	highlight string
}

func fieldText(f htmlx.Field) string { return f.Name + " " + f.Label }

func isConfirm(f htmlx.Field) bool { return confirmField.MatchString(fieldText(f)) }

// classifyPasswordForm decides whether a form sets the signed-in account's
// password without asking for the current one.
func classifyPasswordForm(page *url.URL, form htmlx.Form) passwordClass {
	var pws []htmlx.Field
	for _, f := range form.Fields {
		isPW := f.Type == "password" || strings.Contains(f.Autocomplete, "new-password") || strings.Contains(f.Autocomplete, "current-password")
		if isPW && !decoyField.MatchString(f.Name) {
			pws = append(pws, f)
		}
	}
	if len(pws) == 0 {
		return passwordClass{}
	}
	var names []string
	newCount := 0
	for _, f := range pws {
		names = append(names, f.Name)
		if strings.Contains(f.Autocomplete, "current-password") || (!strings.Contains(f.Autocomplete, "new-password") && currentPassword.MatchString(fieldText(f))) {
			return passwordClass{} // asks for the current password
		}
		if strings.Contains(f.Autocomplete, "new-password") || newPassword.MatchString(fieldText(f)) {
			newCount++
		}
	}
	// A new password and its confirmation: two or three fields, one of
	// them confirming. A lone field is a sign-in, a re-entry prompt (before
	// deleting an account), or a stored secret (settings mark those
	// new-password to keep browsers from filling them: Moodle's cron
	// password); fields that aren't a new password and a confirmation are
	// settings too.
	if len(pws) < 2 || len(pws) > 3 || newCount < 2 || !slices.ContainsFunc(pws, isConfirm) {
		return passwordClass{}
	}
	// Three fields, one named new and one confirming: the third, neither,
	// is the current password, however plainly named (Redmine's password,
	// new_password, new_password_confirmation).
	if len(pws) == 3 && slices.ContainsFunc(pws, func(f htmlx.Field) bool { return explicitlyNew.MatchString(fieldText(f)) && !isConfirm(f) }) {
		others := 0
		for _, f := range pws {
			if !isConfirm(f) && !explicitlyNew.MatchString(fieldText(f)) && !strings.Contains(f.Autocomplete, "new-password") {
				others++
			}
		}
		if others == 1 {
			return passwordClass{}
		}
	}

	// Another account's form: an administrator setting a user's password
	// (BookStack's /settings/users/3, with its roles) needn't know it. A
	// path to one account of many, and fields only an administrator sets.
	if m := oneUser.FindStringSubmatch(page.Path); m != nil && !ownAccount.MatchString(m[1]) &&
		slices.ContainsFunc(form.Fields, func(f htmlx.Field) bool { return f.Type != "password" && managementField.MatchString(f.Name) }) {
		return passwordClass{}
	}
	// The account named in the query (WordPress's user-edit.php?user_id=2).
	for _, u := range []*url.URL{page, form.Action} {
		for k, vs := range u.Query() {
			if userIDParam.MatchString(k) && len(vs) > 0 && vs[0] != "" &&
				slices.ContainsFunc(form.Fields, func(f htmlx.Field) bool { return f.Type != "password" && managementField.MatchString(f.Name) }) {
				return passwordClass{}
			}
		}
	}

	// Registration: text says so, or an empty field asks who the account
	// is (a change form shows the account, filled in or read-only).
	text := strings.Join(form.Labels, " ") + " " + form.Action.Path + " " + page.Path
	if registration.MatchString(text) {
		return passwordClass{}
	}
	// An administrator adding an account (Django admin's
	// /admin/auth/user/add/): a new account has no current password.
	if newAccount.MatchString(page.Path) || newAccount.MatchString(form.Action.Path) {
		return passwordClass{}
	}
	for _, f := range form.Fields {
		switch f.Type {
		case "text", "email", "tel", "":
			if !f.ReadOnly && f.Value == "" && identityField.MatchString(fieldText(f)) && !strings.Contains(f.Autocomplete, "username") &&
				!decoyField.MatchString(f.Name) {
				return passwordClass{}
			}
		}
	}

	// One-time flows: a reset, invitation, or forced update, by path, or a
	// token in the URL or a hidden field.
	for _, u := range []*url.URL{page, form.Action} {
		if oneTimeFlow.MatchString(u.Path) || oneTimeFlow.MatchString(u.RawQuery) {
			return passwordClass{}
		}
		for k := range u.Query() {
			if oneTimeParam.MatchString(k) && !csrfParam.MatchString(k) {
				return passwordClass{}
			}
		}
	}
	for _, f := range form.Fields {
		if f.Type == "hidden" && oneTimeParam.MatchString(f.Name) && !csrfParam.MatchString(f.Name) {
			return passwordClass{}
		}
	}

	why := "the form sets a new password (" + strings.Join(names, ", ") + ") and has no field for the current one"
	return passwordClass{flag: true, why: why, fields: names, highlight: pws[0].Name}
}
