// Package formintent says what a form is for: signing in or up, asking for
// a password reset, searching, editing a record that exists, or creating
// one. The scan's parts that act on forms decide from it, the same way:
// the injection checks (an edit form is put back after each payload, and
// its choices aren't injected), the creation budget (each payload to a
// create form made a record; an edit, a sign-in, or a search made none),
// and the auth checks (a sign-up isn't a password change).
package formintent

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/htmlx"
)

// Intent is what a form is for.
type Intent string

const (
	Unknown Intent = ""
	SignIn  Intent = "sign-in"
	SignUp  Intent = "sign-up"
	Reset   Intent = "reset"  // asks for a password reset (or a sign-in link)
	Search  Intent = "search" // finds or filters what's there
	Edit    Intent = "edit"   // changes a record that exists: a profile, settings
	Create  Intent = "create" // makes a record each time it's sent
	Other   Intent = "other"
)

var (
	// SignUpWords say a form makes an account.
	SignUpWords = regexp.MustCompile(`(?i)sign[\s_-]?up|register|registration|create (?:an |your |new )?account|join|enrol`)
	// AuthPath is a sign-in, sign-up, or password form's path.
	AuthPath = regexp.MustCompile(`(?i)log-?in|sign-?in|sign-?up|session|auth|register|password|forgot|reset|verify|otp|2fa|mfa`)
	// ResetPath is a password reset request's path.
	ResetPath = regexp.MustCompile(`(?i)forgot|lost|reset|recover|password`)
	// editPath is a path that edits an account or a record: its settings,
	// its profile, its edit page.
	editPath = regexp.MustCompile(`(?i)setting|preference|profile|account|/edit|/update|/my(?:/|$)|/me(?:/|$)`)
	// editSegment is an edit page's path, whose record's fields may all be
	// empty (Kimai's /invoice/edit/1: a payment date, a comment).
	editSegment = regexp.MustCompile(`(?i)/edit(?:/|$)`)
	// searchName is a search's field.
	searchName = regexp.MustCompile(`(?i)^(?:q|query|search|term|s|keywords?|filter)$`)
	searchPath = regexp.MustCompile(`(?i)search|find|filter|lookup`)
	// identityField asks who the account is.
	identityField = regexp.MustCompile(`(?i)user|email|e-mail|login|account|name`)
	// decoyField is an autofill decoy (Gitea's _autofill_dummy_username).
	decoyField = regexp.MustCompile(`(?i)dummy|decoy|honeypot|fake`)
)

// createSegment is a path's last segment that says its form creates.
var createSegment = map[string]bool{"new": true, "create": true, "add": true}

// CreatesPath reports whether a path's last segment says its form creates
// (/labels/new, /repo/create, /users/add).
func CreatesPath(path string) bool {
	segs := strings.Split(strings.TrimSuffix(strings.ToLower(path), "/"), "/")
	return createSegment[segs[len(segs)-1]]
}

// textLike are the field types a person types into.
var textLike = map[string]bool{"": true, "text": true, "textarea": true, "email": true, "number": true, "tel": true,
	"url": true, "search": true, "date": true}

// Classify says what f is for. action is where it's sent (its Action, if
// nil).
func Classify(action *url.URL, f htmlx.Form) Intent {
	if action == nil {
		action = f.Action
	}
	path := ""
	if action != nil {
		path = action.Path
	}
	text := strings.Join(f.Labels, " ") + " " + path
	passwords, identity, visible, filled := 0, false, 0, false
	override := ""
	for _, fld := range f.Fields {
		if decoyField.MatchString(fld.Name) {
			continue
		}
		switch {
		case fld.Type == "password":
			passwords++
		case fld.Type == "hidden" && strings.EqualFold(fld.Name, "_method"):
			override = strings.ToUpper(fld.Value)
		case textLike[fld.Type]:
			visible++
			if identityField.MatchString(fld.Name) {
				identity = true
			}
			if fld.Value != "" && !fld.ReadOnly && fld.Type != "date" {
				filled = true
			}
		}
	}
	method := strings.ToUpper(f.Method)
	switch {
	case method == "GET" || method == "":
		if passwords > 0 {
			return SignIn
		}
		return Search
	case SignUpWords.MatchString(text) && passwords != 1:
		return SignUp
	case passwords == 1 && identity && (!filled || AuthPath.MatchString(path)):
		return SignIn // its username filled in on a sign-in page ("remember me"), too
	case passwords == 0 && visible <= 2 && ResetPath.MatchString(path):
		return Reset
	case CreatesPath(path):
		return Create
	case override == "PUT" || override == "PATCH":
		return Edit
	case filled && editPath.MatchString(path), passwords == 0 && editSegment.MatchString(path):
		return Edit
	case passwords > 0:
		return Other // a password change, a deletion's confirmation
	case visible > 0 && searchPath.MatchString(path) && hasSearchField(f):
		return Search
	case visible > 0:
		return Create
	}
	return Other
}

func hasSearchField(f htmlx.Form) bool {
	for _, fld := range f.Fields {
		if searchName.MatchString(fld.Name) {
			return true
		}
	}
	return false
}
