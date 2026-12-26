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
	editPath = regexp.MustCompile(`(?i)setting|preference|profile|account|/edit|/update|/my(?:/|$)|/me(?:/|$)|/(?:info|details)/?$`)
	// editSegment is an edit page's path, whose record's fields may all be
	// empty (Kimai's /invoice/edit/1: a payment date, a comment).
	editSegment  = regexp.MustCompile(`(?i)/edit(?:/|$)`)
	settingsPath = regexp.MustCompile(`(?i)setting|preference`)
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
	passwords, identity, visible, filled, choices := 0, false, 0, false, 0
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
		case fld.Type == "select" || fld.Type == "radio" || fld.Type == "checkbox":
			choices++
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
	case passwords == 0 && visible == 0 && choices > 0 && settingsPath.MatchString(path):
		return Edit // nothing but choices, each what's set now
	case passwords > 0:
		return Other // a password change, a deletion's confirmation
	case visible > 0 && searchPath.MatchString(path) && hasSearchField(f):
		return Search
	case visible > 0:
		return Create
	}
	return Other
}

var (
	// setsRecord is an action that changes the record it names (Dolibarr's
	// action=setnote_public; action=builddoc, which keeps the template
	// chosen), but not one that names a part of it, which may be a new one
	// (action=updateprice, from its page to add a price); addsRecord one
	// that makes another, if only a line of it.
	setsRecord = regexp.MustCompile(`(?i)^(?:set|(?:update|edit|save|modify|change|builddoc)$)`)
	addsRecord = regexp.MustCompile(`(?i)^(?:add|create|new|insert|clone|copy|import|upload|send)|(?:add|create|new)$`)
	actionName = regexp.MustCompile(`(?i)^(?:action|act|do|op|operation|cmd|task|mode|func)$`)
	// recordID is a record's number or UUID, not the 0 of one not made yet.
	recordID = regexp.MustCompile(`(?i)^(?:0*[1-9]\d*|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})$`)
	ownID    = regexp.MustCompile(`(?i)^(?:row_?|record_?|item_?|object_?)?id$`)
)

// EditsRecord reports whether f names, in a hidden field or its address, a
// record that exists and changes it: its action sets something of the
// record's (Dolibarr's id=1 and action=setnote_public, the note empty until
// then), or its fields hold the record's values (OpenEMR's facility, fid=3).
// Classify goes by the address, which may say neither.
func EditsRecord(f htmlx.Form) bool {
	if f.Action == nil || strings.EqualFold(f.Method, "GET") || f.Method == "" || CreatesPath(f.Action.Path) {
		return false
	}
	names, sets, filled := false, false, false
	see := func(name, value string) bool {
		switch {
		case actionName.MatchString(name) && addsRecord.MatchString(value):
			return false
		case actionName.MatchString(name):
			sets = sets || setsRecord.MatchString(value)
		case recordID.MatchString(value):
			names = names || namesRecord(name, f.Action.Path)
		}
		return true
	}
	for k, vs := range f.Action.Query() {
		if len(vs) > 0 && !see(k, vs[0]) {
			return false
		}
	}
	for _, fld := range f.Fields {
		switch {
		case fld.Type == "password":
			return false
		case fld.Type == "hidden":
			if !see(fld.Name, fld.Value) {
				return false
			}
		case textLike[fld.Type]:
			filled = filled || (fld.Value != "" && !fld.ReadOnly && fld.Type != "date" && fld.Type != "number" && !recordID.MatchString(fld.Value))
		}
	}
	return names && (sets || filled)
}

// namesRecord reports whether a parameter holds the ID of the record a page
// is about (id, rowid; facility_id or fid on facilities.php, facid on
// /facture/card.php), not of one it belongs to (a new note's patient, pid).
func namesRecord(name, path string) bool {
	if i := strings.LastIndexAny(strings.TrimSuffix(name, "]"), ".["); i >= 0 {
		name = strings.TrimSuffix(name[i+1:], "]") // Address.Id, user[id]
	}
	if ownID.MatchString(name) {
		return true
	}
	stem, ok := strings.CutSuffix(strings.ToLower(name), "id")
	stem = strings.TrimSuffix(strings.TrimRight(stem, "_-"), "y") // facility, facilities
	if !ok || stem == "" {
		return false
	}
	segs := strings.Split(strings.ToLower(path), "/")
	for i, seg := range segs {
		if strings.HasPrefix(seg, stem) && (i == len(segs)-1 || len(stem) > 2) {
			return true
		}
	}
	return false
}

// rowField is a field of one row of many: opt[3][title], nickname_18.
var rowField = regexp.MustCompile(`^([A-Za-z][\w-]*?)(?:\[(\d+)\]\]?(.*)|_(\d+))$`)

// bulkRows is how many records' rows make a form one that saves many.
const bulkRows = 3

// SavesMany reports whether f shows many records that exist, a row of
// fields for each, and saves them all each time it's sent (OpenEMR's list
// editor, which deletes the list first; its registered forms). A row is a
// record's when a field of it holds a value; those for new ones are empty.
func SavesMany(f htmlx.Form) bool {
	if strings.EqualFold(f.Method, "GET") || f.Method == "" || asksFirst(f.Action) {
		return false
	}
	columns, held := map[string]map[string]bool{}, map[string]bool{}
	for _, fld := range f.Fields {
		m := rowField.FindStringSubmatch(fld.Name)
		if m == nil {
			continue
		}
		row := m[2] + m[4]
		if columns[row] == nil {
			columns[row] = map[string]bool{}
		}
		columns[row][m[1]+m[3]] = true
		if (textLike[fld.Type] || fld.Type == "hidden") && fld.Value != "" && !fld.ReadOnly {
			held[row] = true
		}
	}
	n := 0
	for row := range held {
		if len(columns[row]) > 1 {
			n++
		}
	}
	return n >= bulkRows
}

// firstPage is an address that shows what will be saved and asks before
// doing it (OpenEMR's func=categoriesConfirm).
var firstPage = regexp.MustCompile(`(?:^|[a-z0-9_-])(?:[Cc]onfirm(?:ation)?|[Pp]review)(?:\.\w+)?$`)

func asksFirst(u *url.URL) bool {
	if u == nil {
		return false
	}
	if firstPage.MatchString(u.Path) {
		return true
	}
	for k, vs := range u.Query() {
		if (actionName.MatchString(k) || k == "page") && len(vs) > 0 && firstPage.MatchString(vs[0]) {
			return true
		}
	}
	return false
}

func hasSearchField(f htmlx.Form) bool {
	for _, fld := range f.Fields {
		if searchName.MatchString(fld.Name) {
			return true
		}
	}
	return false
}
