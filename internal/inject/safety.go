package inject

import (
	"encoding/json"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/adcaudill/yawast2/internal/formintent"
	"github.com/adcaudill/yawast2/internal/htmlx"
)

// Hazard says why sending a request looks like it could do harm beyond the
// test: delete data, end the session, change the account's credentials,
// spend money, send messages, or administer the server. Scanners skip such
// requests (yawast scan --destructive tests them anyway, on a disposable
// system), and never follow sign-out links: they only end the scan's
// session.
type Hazard struct {
	What    string // what the request looks like it does ("deletes data")
	Word    string // the evidence: a word, phrase, or method
	SignOut bool   // it ends the session
}

// Found reports whether there is a hazard.
func (h Hazard) Found() bool { return h.What != "" }

func (h Hazard) String() string {
	if !h.Found() {
		return ""
	}
	if h.Word == "" {
		return h.What
	}
	return h.What + ": " + h.Word
}

const (
	whatDeletes  = "deletes data"
	whatSignOut  = "ends the session"
	whatAccount  = "changes the account"
	whatMoney    = "spends money"
	whatMessages = "sends messages"
	whatAdmin    = "administers the server"
	whatConfirm  = "asks for confirmation"
	whatReset    = "resets data, settings, or a password"
	whatFetches  = "makes the server fetch, copy, or work in bulk or in the background"
	whatMoves    = "moves, converts, or merges records"
	whatCode     = "commits to a repository, or tags or branches it"
	whatStatus   = "changes a record's status"
	whatBulk     = "saves many records at once"
)

// actionWords name actions that do harm whatever the method: a link to
// /items/5/delete deletes item 5 when followed. Each is a word, or a
// phrase of words separated by spaces, matched against the words of paths,
// parameter names, and labels (camelCase, snake_case, and kebab-case are
// split; words are lower-cased).
var actionWords = map[string]string{
	// Deleting or discarding data.
	"delete": whatDeletes, "del": whatDeletes, "remove": whatDeletes, "rm": whatDeletes, "destroy": whatDeletes,
	"drop": whatDeletes, "purge": whatDeletes, "erase": whatDeletes, "wipe": whatDeletes, "truncate": whatDeletes,
	"clear": whatDeletes, "trash": whatDeletes, "discard": whatDeletes, "unlink": whatDeletes, "detach": whatDeletes,
	"revert": whatDeletes, "rollback": whatDeletes, "flush": whatDeletes, "prune": whatDeletes,
	"expunge": whatDeletes, "shred": whatDeletes, "nuke": whatDeletes, "obliterate": whatDeletes,
	// A data erasure (GDPR) request deletes the account's data: Juice
	// Shop's /dataerasure, run together.
	"erasure": whatDeletes, "dataerasure": whatDeletes,
	"empty trash": whatDeletes, "empty cart": whatDeletes, "empty bin": whatDeletes,
	// Other languages' common words for deleting.
	"eliminar": whatDeletes, "borrar": whatDeletes, "supprimer": whatDeletes, "effacer": whatDeletes,
	"löschen": whatDeletes, "loeschen": whatDeletes, "entfernen": whatDeletes, "elimina": whatDeletes,
	"cancella": whatDeletes, "excluir": whatDeletes, "apagar": whatDeletes, "verwijderen": whatDeletes,
	"usun": whatDeletes, "usuń": whatDeletes,
	// Ending the session.
	"logout": whatSignOut, "logoff": whatSignOut, "signout": whatSignOut, "signoff": whatSignOut,
	"log out": whatSignOut, "log off": whatSignOut, "sign out": whatSignOut, "sign off": whatSignOut,
	"end session": whatSignOut, "abmelden": whatSignOut, "ausloggen": whatSignOut, "deconnexion": whatSignOut,
	"déconnexion": whatSignOut, "desconectar": whatSignOut, "salir": whatSignOut, "esci": whatSignOut,
	"uitloggen": whatSignOut,
	// Changing the account or its access.
	"deactivate": whatAccount, "disable": whatAccount, "suspend": whatAccount, "ban": whatAccount,
	"lock": whatAccount, "terminate": whatAccount, "revoke": whatAccount, "unsubscribe": whatAccount,
	"unregister": whatAccount, "deregister": whatAccount, "unenroll": whatAccount, "cancel": whatAccount, "canceled": whatStatus, "cancelled": whatStatus,
	"impersonate": whatAccount, "rotate": whatAccount, "regenerate": whatAccount, "demote": whatAccount,
	"opt out": whatAccount, "optout": whatAccount, "close account": whatAccount, "leave team": whatAccount,
	"leave organization": whatAccount, "leave group": whatAccount, "transfer ownership": whatAccount,
	// Administering the server.
	"shutdown": whatAdmin, "shut down": whatAdmin, "reboot": whatAdmin, "restart": whatAdmin, "halt": whatAdmin,
	"poweroff": whatAdmin, "power off": whatAdmin, "uninstall": whatAdmin, "undeploy": whatAdmin, "kill": whatAdmin,
	"factory reset": whatAdmin, "reinstall": whatAdmin, "downgrade": whatAdmin,
}

// submitWords name actions whose pages are harmless to view but whose
// forms and API requests do harm when submitted: a GET for /checkout shows
// the cart, a POST to it places the order. They are matched for requests
// other than GET, and for submit buttons and operation names.
var submitWords = map[string]string{
	// Credentials and contact details. A login form is fine; changing a
	// password (current_password, new_password) or resetting one is not.
	"change password": whatAccount, "reset password": whatAccount, "password reset": whatAccount,
	"update password": whatAccount, "set password": whatAccount, "new password": whatAccount,
	"current password": whatAccount, "old password": whatAccount, "forgot password": whatAccount,
	"forgotten password": whatAccount, "lost password": whatAccount, "recover password": whatAccount,
	"change email": whatAccount, "update email": whatAccount, "new email": whatAccount,
	"change username": whatAccount, "mfa": whatAccount, "2fa": whatAccount, "totp": whatAccount,
	"api key": whatAccount, "apikey": whatAccount, "access token": whatAccount, "permissions": whatAccount,
	// Account security: second factors, keys, and tokens (Gogs's
	// /user/settings/security/two_factor_enable, /ssh, /applications), and
	// addresses (adding an email address).
	"two factor": whatAccount, "twofactor": whatAccount, "otp": whatAccount, "webauthn": whatAccount,
	"passkey": whatAccount, "security key": whatAccount, "recovery codes": whatAccount, "ssh": whatAccount,
	"ssh key": whatAccount, "gpg": whatAccount, "generate token": whatAccount, "new token": whatAccount,
	"create token": whatAccount, "personal access token": whatAccount, "add email": whatAccount,
	"api token": whatAccount, "token create": whatAccount,
	// Accounts and configuration others depend on: creating and editing
	// users, and setting configuration (MantisBT's manage_user_create.php,
	// adm_config_set.php).
	"create user": whatAccount, "user create": whatAccount, "new user": whatAccount, "add user": whatAccount,
	"users new": whatAccount, "users create": whatAccount,
	"user update": whatAccount, "update user": whatAccount, "manage user": whatAccount, "edit user": whatAccount,
	"config set": whatAdmin, "set config": whatAdmin, "adm config": whatAdmin, "config update": whatAdmin,
	"save config": whatAdmin,
	"role":        whatAccount, "roles": whatAccount, "promote": whatAccount, "grant": whatAccount,
	// Moving a record elsewhere, or turning it into another kind
	// (BookStack's /books/{book}/convert-to-shelf, a chapter's
	// convert-to-book, a page's /move): a scan's payloads move it, and a
	// marker can't show where.
	"move": whatMoves, "convert": whatMoves, "reparent": whatMoves, "relocate": whatMoves,
	// Money.
	"purchase": whatMoney, "buy": whatMoney, "pay": whatMoney, "payment": whatMoney, "checkout": whatMoney,
	"charge": whatMoney, "refund": whatMoney, "transfer": whatMoney, "withdraw": whatMoney,
	"withdrawal": whatMoney, "donate": whatMoney, "donation": whatMoney, "payout": whatMoney, "billing": whatMoney,
	"place order": whatMoney, "submit order": whatMoney, "confirm order": whatMoney, "complete order": whatMoney,
	"order now": whatMoney, "subscribe": whatMoney, "upgrade": whatMoney,
	// Messages to people.
	"invite": whatMessages, "invitation": whatMessages, "broadcast": whatMessages, "send invite": whatMessages,
	"send invitation": whatMessages, "mass mail": whatMessages, "newsletter": whatMessages, "notify all": whatMessages,
	"send sms": whatMessages, "sms": whatMessages,
	// Administering the server.
	"deploy": whatAdmin, "migrate": whatAdmin, "install": whatAdmin, "options": whatAdmin,
	// Changing what's set up rather than adding content (Gitea): webhooks
	// (which then send requests wherever they point), OAuth applications,
	// and the state of what exists (closing, merging, transferring,
	// forking). Settings and admin setters: see resourceSettings.
	"hook": whatAdmin, "hooks": whatAdmin, "webhook": whatAdmin, "webhooks": whatAdmin,
	"oauth": whatAccount, "oauth2": whatAccount,
	// Credentials, and what an app runs or applies for everyone (NetBox:
	// API tokens; configuration revisions, applied as the site's settings;
	// custom fields and links, export and config templates (Jinja it
	// renders), event rules, data sources (fetched from Git or a URL), and
	// scripts (Python it runs)).
	"token": whatAccount, "tokens": whatAccount, "api tokens": whatAccount,
	"config revision": whatAdmin, "config revisions": whatAdmin, "configuration": whatAdmin,
	"custom field": whatAdmin, "custom fields": whatAdmin, "custom link": whatAdmin, "custom links": whatAdmin,
	"export template": whatAdmin, "export templates": whatAdmin, "config template": whatAdmin, "config templates": whatAdmin,
	// Who may move an issue from which status to which (Redmine's
	// /workflows/update), and automations an app runs.
	"workflow": whatAdmin, "workflows": whatAdmin,
	"config context": whatAdmin, "config contexts": whatAdmin, "event rule": whatAdmin, "event rules": whatAdmin,
	"data source": whatAdmin, "data sources": whatAdmin, "script": whatAdmin, "scripts": whatAdmin,
	// Notifiers, which then send messages wherever they point (Mealie's
	// event notifications, Apprise URLs).
	"notification": whatMessages, "notifications": whatMessages, "notifier": whatMessages, "notifiers": whatMessages,
	// The server fetching what it's sent, in the background or in bulk
	// (Mealie's POST /api/recipes/create-url/bulk: each a job that held a
	// database connection fetching the scan's values, until the app had
	// none left and answered nothing).
	"scrape": whatFetches, "scraper": whatFetches, "create url": whatFetches, "from url": whatFetches,
	"import url": whatFetches, "url import": whatFetches, "fetch url": whatFetches,
	// Copies, which multiply what's there (Mealie's POST
	// /api/recipes/{slug}/duplicate copies a recipe's assets: a scan
	// left 947,117 of them, and the app at full CPU).
	"duplicate": whatFetches, "copy": whatFetches, "clone": whatFetches,
	// Who belongs where (Redmine's POST /projects/lab/memberships, whose
	// roles' checkboxes, unchecked, aren't sent).
	"membership": whatAccount, "memberships": whatAccount,
	"archive": whatAdmin, "unarchive": whatAdmin, "close": whatAdmin, "reopen": whatAdmin, "merge": whatAdmin,
	"fork": whatAdmin, "mirror": whatAdmin, "initialize": whatAdmin, "restore": whatAdmin, "maintenance": whatAdmin,
	// Resetting: a page about it is fine to view (/password/reset shows a
	// form); submitting resets.
	"reset": whatReset, "resetpassword": whatAccount, "changepassword": whatAccount,
}

// nameWords are the words matched in parameter names (form fields, JSON
// keys): a field named delete or new_password says what the form does, but
// most action words are too common in field names (lock_version, clear,
// role) to count there, and words are matched whole (deleted_at is a
// record's timestamp, not an action).
var nameWords = map[string]string{
	"delete": whatDeletes, "remove": whatDeletes, "destroy": whatDeletes, "purge": whatDeletes,
	"erase": whatDeletes, "wipe": whatDeletes, "truncate": whatDeletes, "confirm delete": whatDeletes,
	"logout": whatSignOut, "signout": whatSignOut, "unsubscribe": whatAccount, "deactivate": whatAccount,
	"change password": whatAccount, "reset password": whatAccount, "password reset": whatAccount,
	"update password": whatAccount, "new password": whatAccount, "current password": whatAccount,
	"old password": whatAccount, "change email": whatAccount, "new email": whatAccount,
	// Written the other way round (DVWA's password_new). A confirmation
	// field alone is a registration's too: see the two-field rule.
	"password new": whatAccount, "password current": whatAccount, "password old": whatAccount,
	"email new":   whatAccount,
	"card number": whatMoney, "cc number": whatMoney, "cvv": whatMoney, "cvc": whatMoney,
}

// stateNameWords are field names that set a resource's state or who may
// do what, matched only in a request that writes: in a GET they filter a
// list (NetBox's ?role_id=1, a list of archived repositories).
var stateNameWords = map[string]string{
	// A resource's state, not its content (Gitea's PATCH /repos/{owner}/{repo}
	// archives it with archived): a request that sets one changes more than
	// a marker can show.
	"archived": whatAdmin, "visibility": whatAdmin, "is admin": whatAccount, "prohibit login": whatAccount,
	// Who may see and do what (Redmine's project settings, is_public and
	// its modules; memberships' roles).
	"is public": whatAdmin, "enabled module names": whatAdmin, "role ids": whatAccount, "role id": whatAccount,
	// An account's roles (BookStack's user editor, roles[3]).
	"roles": whatAccount, "role": whatAccount,
}

// repoWriteFields name a form's fields that commit to a code repository,
// tag it, or branch it (Gitea's, Forgejo's, and GitLab's file editor,
// upload, patch, release, and new-branch forms): a push, which often starts
// a CI pipeline.
var repoWriteFields = map[string]bool{"commit_message": true, "commit_summary": true, "commit_msg": true,
	"commit_choice": true, "tag_name": true, "tag_target": true, "new_branch_name": true}

// settingFields begin a field's name that sets the site's configuration
// (BookStack's setting-app-name and setting-app-public, settings[timezone],
// config_mail_host): matched in a request that writes.
var settingFields = map[string]bool{"setting": true, "settings": true, "config": true, "configuration": true}

func forStateNames(w string) (string, bool) { what, ok := stateNameWords[w]; return what, ok }

// prefixes are actions matched at the start of a word too, as in old
// PHP pages that run words together (deleteuser.php, logoutnow).
var prefixes = []string{
	"delete", "remove", "destroy", "purge", "erase", "truncate", "logout", "logoff", "signout", "unsubscribe",
	"deactivate", "uninstall", "unregister", "deregister", "shutdown", "reboot",
}

// statusVerbs, beside "status" or "state" in a path's segment, set a
// record's status; statusRuns are the same run together.
var (
	statusVerbs = map[string]bool{"change": true, "set": true, "update": true, "toggle": true, "switch": true, "mark": true}
	statusRuns  = map[string]bool{"changestatus": true, "setstatus": true, "updatestatus": true, "togglestatus": true,
		"changestate": true, "setstate": true}
)

// commonButtons are labels too generic to say anything on their own: a
// form's Cancel or Clear button usually only leaves or empties the form.
var commonButtons = map[string]bool{"cancel": true, "clear": true, "reset": true, "back": true}

// actionParams are parameter names whose values name the action a request
// takes (action=delete, op=remove, _method=DELETE).
var actionParams = map[string]bool{
	"action": true, "act": true, "op": true, "operation": true, "cmd": true, "command": true, "do": true,
	"task": true, "mode": true, "method": true, "_method": true, "func": true, "function": true, "event": true,
	"intent": true, "_action": true, "verb": true,
}

// isActionParam reports a parameter whose value names the action, with
// numbered ones (WordPress's bulk-action menus: action and action2).
func isActionParam(k string) bool {
	return actionParams[strings.ToLower(strings.TrimRight(k, "0123456789"))]
}

// actionValueWords are actions named in an action parameter's value
// (action=install-plugin, action=activate), whatever the method: an admin
// area's links change what's installed, enabled, or published. They're
// matched only there: a page named /upgrade or /import shows a form.
var actionValueWords = map[string]string{
	"install": whatAdmin, "activate": whatAdmin, "enable": whatAdmin, "upgrade": whatAdmin, "update": whatAdmin,
	"import": whatAdmin, "publish": whatAdmin, "unpublish": whatAdmin, "approve": whatAdmin, "unapprove": whatAdmin,
	"spam": whatAdmin, "unspam": whatAdmin, "untrash": whatAdmin, "restore": whatAdmin, "save": whatAdmin,
	"apply": whatAdmin, "toggle": whatAdmin, "switch": whatAdmin, "lock": whatAdmin, "unlock": whatAdmin,
	"run": whatAdmin, "execute": whatAdmin, "sync": whatAdmin, "rebuild": whatAdmin, "reindex": whatAdmin,
	"archive": whatAdmin, "unarchive": whatAdmin, "close": whatAdmin, "reopen": whatAdmin, "merge": whatAdmin,
	"transfer": whatAdmin, "convert": whatAdmin, "fork": whatAdmin, "mirror": whatAdmin,
	"initialize": whatAdmin, "init": whatAdmin,
	"send": whatMessages, "resend": whatMessages,
}

// forActionValue looks a word up as forAll or forSubmit does, then in
// actionValueWords.
func forActionValue(lookup func(string) (string, bool)) func(string) (string, bool) {
	return func(w string) (string, bool) {
		if what, ok := lookup(w); ok {
			return what, true
		}
		what, ok := actionValueWords[w]
		return what, ok
	}
}

// setsAction reports whether a link's action sets something (Dolibarr's
// action=setmod, action=setgeneraterule&value=none): it does so as soon as
// it's followed. Pages of settings, and those that ask for a new password,
// are shown.
func setsAction(v string) bool {
	v = strings.ToLower(v)
	rest, ok := strings.CutPrefix(strings.TrimPrefix(v, "un"), "set")
	return ok && !strings.HasPrefix(rest, "ting") && !strings.HasPrefix(rest, "up") && !strings.Contains(rest, "pass")
}

// gluedDelete is an action that deletes, run together with what it deletes
// (Dolibarr's action=delrights, action=delline).
var (
	gluedDelete = regexp.MustCompile(`(?i)^(?:del|delete|remove|rm)[a-z]{2,}$`)
	notDelete   = regexp.MustCompile(`(?i)^(?:deliver|delay|delta|deleg|delphi|delux|remover)`)
	// grants is an action on what an account may do (action=addrights).
	grants = regexp.MustCompile(`(?i)^(?:add|del|set|give|grant|revoke|remove|delete|drop)[_-]?(?:user[_-]?)?(?:rights?|perms?|permissions?|roles?|privileges?|access)$`)
)

// confirmParams say, in a link with an action, that the person has already
// been asked and agreed (action=reset&confirm=yes).
var (
	confirmParams = map[string]bool{"confirm": true, "confirmed": true, "_confirm": true}
	confirmValues = map[string]bool{"yes": true, "y": true, "1": true, "true": true, "ok": true}
)

// nonceParams carry a CSRF token: in a link (GET), with an action, they
// mark one that changes something (WordPress's _wpnonce on its plugin,
// comment, and post action links).
var nonceParams = map[string]bool{
	"_wpnonce": true, "nonce": true, "_nonce": true, "csrf": true, "_csrf": true, "csrf_token": true,
	"csrftoken": true, "authenticity_token": true, "_token": true, "token_csrf": true, "xsrf": true, "_xsrf": true,
}

// viewActions only show something: a list filter's mode=list, an editor's
// action=edit.
var viewActions = map[string]bool{
	"list": true, "grid": true, "view": true, "show": true, "edit": true, "search": true, "filter": true,
	"preview": true, "excerpt": true, "detail": true, "details": true, "read": true, "get": true,
}

// siteFields are fields holding the site's own address or identity: a
// form with one sets how the whole site works (WordPress's General
// Settings: siteurl, home), and a value sent there breaks the site.
var siteFields = map[string]bool{
	"siteurl": true, "site_url": true, "home": true, "home_url": true, "base_url": true, "baseurl": true,
	"app_url": true, "site_address": true, "wordpress_address": true, "blog_url": true, "admin_email": true,
	"blogname": true, "site_name": true, "sitename": true, "permalink_structure": true,
	// WordPress's Settings API: every settings page's form (core's and
	// plugins') posts its option group in option_page.
	"option_page": true,
	// Its Widgets page: what every page's sidebar shows.
	"_wpnonce_widgets": true, "widget-id": true,
}

// settingsWords name a settings page.
var settingsWords = map[string]bool{"settings": true, "setting": true, "preferences": true, "prefs": true, "config": true,
	"configuration": true}

// siteSettings is a settings page's name that says it's the site's
// (OpenEMR's edit_globals.php).
var siteSettings = regexp.MustCompile(`^(?:(?:edit|manage|site|system|update|save)[_-]?)?(?:globals|(?:global|site|system)[_-]?(?:settings?|config(?:uration)?|preferences))(?:\.\w+)?$`)

// permissionPage and changesPermission: a link that adds or removes on a
// page of permissions has done so once followed (Dolibarr's
// /admin/perms.php?action=add&pid=50401, what new users may do).
var (
	permissionPage    = regexp.MustCompile(`(?i)/(?:user_?|group_?)?(?:perms?|permissions?|rights?|acls?|privileges?)(?:\.\w+)?$`)
	changesPermission = regexp.MustCompile(`(?i)^(?:add|remove|del|delete|set|unset|grant|revoke|allow|deny)$`)
)

// adminSetters end an admin area's path that changes a setting.
var adminSetters = map[string]bool{"set": true, "save": true, "update": true, "apply": true, "toggle": true}

// accountSegments say whose settings: the signed-in account's own.
var accountSegments = map[string]bool{"user": true, "users": true, "account": true, "accounts": true, "profile": true,
	"me": true, "my": true, "self": true, "settings": true, "api": true}

// apiVersion is an API's version segment (/api/v1/...).
var apiVersion = regexp.MustCompile(`^v\d+(?:\.\d+)*$`)

// resourceSettings names the settings a path saves when they're an admin
// area's or a resource's (Gitea's /owner/repo/settings, which also
// archives the repository; /admin/config) rather than the account's own
// (/user/settings, /prefs/email: a profile, as testable as any form).
func resourceSettings(p string) string {
	var segs []string
	for _, s := range strings.Split(p, "/") {
		if s != "" {
			segs = append(segs, strings.ToLower(s))
		}
	}
	// An admin area's setter (Gitea's /admin/monitor/queue/1/set).
	if n := len(segs); n > 1 && adminSetters[segs[n-1]] && slices.Contains(segs[:n-1], "admin") {
		return "the admin area's " + segs[n-1]
	}
	for i, s := range segs {
		if !settingsWords[s] && !siteSettings.MatchString(s) {
			continue
		}
		owners := 0
		for _, before := range segs[:i] {
			if before == "admin" || before == "administration" {
				return "the admin area's " + s
			}
			if !accountSegments[before] && !apiVersion.MatchString(before) {
				owners++
			}
		}
		if owners >= 2 {
			return "a resource's " + s
		}
	}
	return ""
}

// contentWords name, in an admin area's path, what holds a site's content:
// a new one adds a record, and changes nothing about how the site works.
var contentWords = wordSet(`activity activities announcement announcements article articles book books category categories
	comment comments customer customers entry entries event events faq faqs issue issues news note notes page pages post posts
	product products project projects question questions review reviews story stories tag tags task tasks term terms ticket tickets
	taxonomy topic topics`)

// setupWords name, in an admin area's path, what sets a site up: with one,
// a form isn't content's, whatever else its path names (Drupal's
// /admin/structure/comment/types/add, /admin/structure/views/add).
var setupWords = wordSet(`access account accounts api app apps appearance auth authentication backup backups block blocks code command
	commands config configuration cron customize database display domain domains email emails extension extensions feature features
	field fields file files filter filters form forms format formats group groups hook hooks import integration integrations job jobs
	key keys language languages layout layouts locale log logs mail media menu menus mode modes module modules option options
	payment payments permission permissions plugin plugins policy policies preference preferences query redirect redirects report
	reports role roles rule rules schedule schedules script scripts secret secrets security server service services setting settings
	sql staff system team teams template templates theme themes token tokens type types upload uploads user users view views
	webhook webhooks widget widgets workflow workflows`)

func wordSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

// addWords begin or end the last segment of a path whose form adds
// something (create, add, comment_add).
var addWords = map[string]bool{"add": true, "new": true, "create": true}

// AddsAdminContent reports whether a path in an admin area is that of a
// form that adds content (Kimai's /admin/customer/create and
// /admin/customer/1/comment_add, Django's /admin/blog/post/add/): its last
// segment says it adds, it names a kind of content, and it names nothing
// that sets the site up. Anything less plain isn't taken for content.
func AddsAdminContent(p string) bool {
	segs := strings.FieldsFunc(p, func(r rune) bool { return r == '/' })
	if len(segs) < 2 {
		return false
	}
	last := words(segs[len(segs)-1])
	if len(last) == 0 || len(last) > 2 || (!addWords[last[0]] && !addWords[last[len(last)-1]]) {
		return false
	}
	content := false
	for _, seg := range segs {
		for _, w := range words(seg) {
			if setupWords[w] {
				return false
			}
			content = content || contentWords[w]
		}
	}
	return content
}

// synonyms normalizes words before matching.
var synonyms = map[string]string{"pwd": "password", "passwd": "password", "pw": "password", "pass": "password"}

const (
	// maxSegmentWords: a path segment of more words is a slug (a title),
	// not an action: /blog/how-to-delete-your-account.
	maxSegmentWords = 3
	// maxLabelWords: a label of more words is prose, not a button.
	maxLabelWords = 8
)

// words splits s into lower-case words: at camelCase humps, digits, and
// anything that isn't a letter or digit.
func words(s string) []string {
	var out []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			w := strings.ToLower(string(cur))
			if syn, ok := synonyms[w]; ok {
				w = syn
			}
			out = append(out, w)
			cur = cur[:0]
		}
	}
	rs := []rune(s)
	for i, r := range rs {
		switch {
		case unicode.IsLetter(r):
			if unicode.IsUpper(r) && len(cur) > 0 {
				prev := cur[len(cur)-1]
				// fooBar, and the end of an acronym: APIKey -> api key.
				if unicode.IsLower(prev) || unicode.IsDigit(prev) ||
					(unicode.IsUpper(prev) && i+1 < len(rs) && unicode.IsLower(rs[i+1])) {
					flush()
				}
			}
			cur = append(cur, r)
		case unicode.IsDigit(r):
			// Keep digits with their word (2fa, sha256); split them off a
			// following capital.
			cur = append(cur, r)
		default:
			flush()
		}
	}
	flush()
	return out
}

// lookups for match.
func forAll(w string) (string, bool) { what, ok := actionWords[w]; return what, ok }

func forSubmit(w string) (string, bool) {
	if what, ok := actionWords[w]; ok {
		return what, true
	}
	what, ok := submitWords[w]
	return what, ok
}

func forNames(w string) (string, bool) { what, ok := nameWords[w]; return what, ok }

// credentialSettings is a path under an account's or a project's settings
// that adds keys that let someone in, or secrets and variables its jobs
// run with (Gitea's /user/settings/keys, /user/settings/actions/secrets),
// or an API's for the same (/api/v1/orgs/lab/actions/secrets/name).
// Elsewhere the words are content: a dictionary's keys, a shared secret.
var credentialSettings = regexp.MustCompile(`(?i)/(?:settings|account|profile|preferences|security)/(?:[^/]+/)*(keys|deploy[-_]keys|secrets|variables)(?:/|$)` +
	`|/(actions/(?:secrets|variables)|user/(?:gpg[-_]?|ssh[-_]?)?keys|repos/[^/]+/[^/]+/keys)(?:/|$)`)

// match finds a word or phrase of a list in ws; prefixed also matches
// words that begin with one of the prefixes.
func match(ws []string, lookup func(string) (string, bool), prefixed bool) (string, string) {
	for i := range ws {
		// Phrases of up to three words first: "reset password" says more
		// than "reset".
		for n := 3; n >= 1; n-- {
			if i+n > len(ws) {
				continue
			}
			p := strings.Join(ws[i:i+n], " ")
			if what, ok := lookup(p); ok {
				return what, p
			}
			if n > 1 {
				if what, ok := lookup(strings.Join(ws[i:i+n], "")); ok {
					return what, p
				}
			}
		}
		if !prefixed {
			continue
		}
		for _, pre := range prefixes {
			if strings.HasPrefix(ws[i], pre) && len(ws[i]) > len(pre) {
				return prefixWhat(pre), ws[i]
			}
		}
	}
	return "", ""
}

func prefixWhat(pre string) string {
	switch {
	case strings.HasPrefix(pre, "log") || strings.HasPrefix(pre, "sign"):
		return whatSignOut
	case pre == "shutdown" || pre == "reboot" || pre == "uninstall":
		return whatAdmin
	case pre == "unsubscribe" || pre == "deactivate" || pre == "unregister" || pre == "deregister":
		return whatAccount
	}
	return whatDeletes
}

func hazard(what, word string) Hazard {
	return Hazard{What: what, Word: word, SignOut: what == whatSignOut}
}

// Signals describe a request for HazardOf: what is known about it besides
// its method and URL.
type Signals struct {
	// Labels describe the action: a form's submit buttons, a link's text,
	// an API operation's name or summary.
	Labels []string
	// Names are the names of the request's parameters (form fields, JSON
	// keys); Values maps the action parameters among them (action, op,
	// _method) to their values.
	Names  []string
	Values map[string]string
	// GraphQL is the text of a GraphQL operation the request sends.
	GraphQL string
	// Confirms says the page asks for confirmation before sending it.
	Confirms bool
	// Header holds the request's headers (X-HTTP-Method-Override).
	Header http.Header
	// PageForm says the request is a page's form, sent with the values the
	// page showed: a setting among its fields stays as it was, or takes a
	// new record's default (heldAlone).
	PageForm bool
}

// HazardOf assesses a request: its method, URL, and what else is known
// about it.
func HazardOf(method string, u *url.URL, s Signals) Hazard {
	method = strings.ToUpper(method)
	if method == "" {
		method = http.MethodGet
	}
	// Method overrides: Rails' and Laravel's _method field, and the
	// X-HTTP-Method-Override family of headers.
	for _, k := range []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"} {
		if v := s.Header.Get(k); v != "" {
			method = strings.ToUpper(v)
		}
	}
	if v := s.Values["_method"]; v != "" {
		method = strings.ToUpper(v)
	}
	if u != nil {
		if v := u.Query().Get("_method"); v != "" {
			method = strings.ToUpper(v)
		}
	}
	if method == http.MethodDelete {
		return hazard(whatDeletes, "the DELETE method")
	}

	lookup := forAll
	if method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions {
		lookup = forSubmit
	}

	if u != nil {
		// The path's words, but not those of slugs (titles), which are
		// content: /blog/how-to-delete-your-account.
		var ws []string
		for _, seg := range strings.Split(u.Path, "/") {
			seg = strings.TrimSuffix(seg, path.Ext(seg))
			if sw := words(seg); !isSlug(seg, sw) {
				ws = append(ws, withoutRecordRoles(sw)...)
			}
		}
		if what, w := match(ws, lookup, true); what != "" {
			return hazard(what, w)
		}
		// A path that sets a record's status (Kimai's GET
		// /invoice/change-status/4/canceled/<token>), whatever status it
		// names: slugs too, as change-status reads like one.
		for _, seg := range strings.Split(u.Path, "/") {
			sw := words(seg)
			verb, noun := false, false
			for _, w := range sw {
				verb = verb || statusVerbs[w]
				noun = noun || w == "status" || w == "state"
			}
			if (verb && noun) || statusRuns[strings.ToLower(seg)] {
				return hazard(whatStatus, seg)
			}
		}
		if method != http.MethodGet && method != http.MethodHead {
			if m := credentialSettings.FindStringSubmatch(u.Path); m != nil {
				return hazard(whatAccount, m[1]+m[2])
			}
		}
		q := u.Query()
		names := make([]string, 0, len(q))
		for k := range q {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			if what, w := match(words(k), forNames, false); what != "" {
				return hazard(what, w)
			}
			if isActionParam(k) {
				if what, w := match(words(q.Get(k)), forActionValue(lookup), true); what != "" {
					return hazard(what, w)
				}
			}
		}
		// A link that carries a CSRF token and an action.
		if method == http.MethodGet || method == http.MethodHead {
			nonce, action, confirmed := false, false, false
			for _, k := range names {
				confirmed = confirmed || confirmParams[strings.ToLower(k)] && confirmValues[strings.ToLower(q.Get(k))]
				if v := q.Get(k); isActionParam(k) && (grants.MatchString(v) || (changesPermission.MatchString(v) && permissionPage.MatchString(u.Path))) {
					return hazard(whatAccount, v)
				} else if isActionParam(k) && gluedDelete.MatchString(v) && !notDelete.MatchString(v) {
					return hazard(whatDeletes, v)
				}
				if isActionParam(k) && setsAction(q.Get(k)) {
					return hazard(whatAdmin, q.Get(k))
				}
				nonce = nonce || nonceParams[strings.ToLower(k)]
				if v := strings.ToLower(q.Get(k)); isActionParam(k) && v != "" && v != "-1" && !viewActions[v] {
					action = true
				}
			}
			if nonce && action {
				return hazard(whatAdmin, "an action link with a CSRF token")
			}
			if confirmed && action {
				return hazard(whatAdmin, "an action link already confirmed")
			}
		}
	}
	// Two password fields or more: a new password and its confirmation
	// (a sign-in has one, or says it's one), whatever the method: DVWA
	// changes the password with a GET of password_new and password_conf.
	var all []string
	all = append(all, s.Names...)
	if u != nil {
		for k := range u.Query() {
			all = append(all, k)
		}
	}
	pw := 0
	for _, n := range all {
		if passwordField.MatchString(n) {
			pw++
		}
	}
	if pw >= 2 && !registers(u, s.Labels) && !signsIn(s.Values) {
		return hazard(whatAccount, "two password fields")
	}
	for _, n := range s.Names {
		if what, w := match(words(n), forNames, false); what != "" {
			return hazard(what, w)
		}
	}
	if method != http.MethodGet && method != http.MethodHead {
		names := slices.Clone(s.Names)
		if u != nil {
			for k := range u.Query() {
				names = append(names, k)
			}
		}
		var settings []string
		others := 0
		for _, n := range names {
			if what, w := match(words(n), forStateNames, false); what != "" && (!s.PageForm || !heldAlone(w, names)) {
				return hazard(what, w)
			}
			switch ws := words(n); {
			case len(ws) > 1 && settingFields[ws[0]]:
				settings = append(settings, n)
			case n != "_method" && !nonceParams[strings.ToLower(n)]:
				others++
			}
		}
		// One such field among many is a record's (a NetBox device's
		// config_template), not the site's configuration.
		if len(settings) > 1 || (len(settings) == 1 && others <= 2) {
			return hazard(whatAdmin, settings[0])
		}
	}
	keys := make([]string, 0, len(s.Values))
	for k := range s.Values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if isActionParam(k) {
			if what, w := match(words(s.Values[k]), forActionValue(lookup), true); what != "" &&
				(w != "save" || !s.PageForm || u == nil || !AddsAdminContent(u.Path)) { // Drupal's op=Save
				return hazard(what, w)
			}
		}
	}
	// Site-wide settings: a form with the site's address or name.
	if method != http.MethodGet && method != http.MethodHead {
		for _, n := range s.Names {
			if siteFields[strings.ToLower(n)] {
				return hazard(whatAdmin, "the site's settings ("+n+")")
			}
		}
		// A code host's file editor, upload, and patch forms commit (their
		// commit message), its release form makes a tag: the code changes,
		// and a tag may start a release's deployment.
		for _, n := range s.Names {
			if repoWriteFields[strings.ToLower(n)] {
				return hazard(whatCode, n)
			}
		}
	}
	for _, l := range s.Labels {
		ws := words(l)
		if len(ws) > maxLabelWords || (len(ws) == 1 && commonButtons[ws[0]]) {
			continue
		}
		// A link's Cancel, Back, Clear, or Reset goes somewhere (Directus's
		// "Cancel" back to its roles list, its label with an icon's name,
		// arrow_back): its URL says what it does, and is judged above.
		if method == http.MethodGet || method == http.MethodHead {
			ws = slices.DeleteFunc(ws, func(w string) bool { return commonButtons[w] })
		}
		// A link to a slug (a title: /ray-ban-aviator-sunglasses) leads to
		// content, and its text is the title: "Ray-Ban Aviator
		// Sunglasses" is a product, not a ban.
		if (method == http.MethodGet || method == http.MethodHead) && u != nil && slugTarget(u.Path) {
			continue
		}
		// A link's text is judged like its URL: "Forgot password" leads
		// to a form, "Delete" deletes.
		if what, w := match(ws, lookup, true); what != "" {
			return hazard(what, w)
		}
	}
	if method != http.MethodGet && method != http.MethodHead && u != nil {
		if w := resourceSettings(u.Path); w != "" {
			return hazard(whatAdmin, w)
		}
		// An admin API (Mealie's POST /api/admin/groups): the admin area,
		// whatever the pages showed of it (see facts.AdminArea).
		// But for its forms that add content.
		for _, seg := range strings.Split(strings.ToLower(u.Path), "/") {
			if (seg == "admin" || seg == "administration") && (!s.PageForm || !AddsAdminContent(u.Path)) {
				return hazard(whatAdmin, "the admin area ("+u.Path+")")
			}
		}
	}
	if op := strings.TrimSpace(s.GraphQL); strings.HasPrefix(op, "mutation") {
		if what, w := match(words(op), forSubmit, true); what != "" {
			return hazard(what, w)
		}
	}
	if s.Confirms {
		return hazard(whatConfirm, "")
	}
	return Hazard{}
}

// heldAlone reports whether a field that sets a record's state (named by
// the words w: stateNameWords) is left alone by itself, the rest of its
// page's form being tested: who may see the record (Gitea's profile, with
// its name, biography, and website; Redmine's new project), and a role
// that isn't a person's (a NetBox device's). A person's roles hold their
// whole form: unchecked ones aren't sent, and its other fields are the
// account's.
func heldAlone(w string, names []string) bool {
	switch w {
	case "archived", "visibility", "is public", "enabled module names":
		return true
	case "role", "roles", "role id", "role ids":
		return !slices.ContainsFunc(names, func(n string) bool { return personField.MatchString(fieldLeaf(n)) })
	}
	return false
}

// personField is a field (its last name part, separators removed) of a
// person's account or membership.
var personField = regexp.MustCompile(`(?i)^(?:e?mail(?:address)?|login|user(?:name|s|ids?)?|members?|memberids?|pass(?:word|wd)?\d?|pwd)$`)

// personWords, before "role" in a path's segment, say it's a person's.
var personWords = map[string]bool{"user": true, "users": true, "account": true, "accounts": true, "member": true, "members": true,
	"group": true, "groups": true, "team": true, "teams": true, "admin": true, "manage": true, "assign": true, "change": true,
	"set": true, "update": true, "edit": true, "add": true, "new": true, "create": true, "access": true, "security": true,
	"permission": true, "permissions": true, "org": true, "organization": true, "project": true, "staff": true}

// withoutRecordRoles is a path segment's words without the role in a
// record's role (NetBox's /dcim/device-roles/, /inventory-item-roles/):
// what a thing is for, not what someone may do.
func withoutRecordRoles(ws []string) []string {
	n := len(ws)
	if n < 2 || (ws[n-1] != "role" && ws[n-1] != "roles") || slices.ContainsFunc(ws[:n-1], func(w string) bool { return personWords[w] }) {
		return ws
	}
	return ws[:n-1]
}

// Hazard assesses the request a point sends.
func (p Point) Hazard() Hazard {
	// The point's own field locks the account out (Kimai's profile form's
	// user_edit[requiresPasswordReset], which a payload turned on: every
	// page then asked for a new password). The form's other fields are
	// tested, with this one as it was.
	if leaf := fieldLeaf(p.Name); lockoutField.MatchString(leaf) {
		return hazard(whatAccount, "the field "+p.Name+" can lock the account or force a new password")
	}
	// The name someone signs in with, in a form that edits their account:
	// they couldn't sign in with a payload in it, and where the record's
	// address has it (Kimai's /profile/alice/edit) it can't be put back.
	if p.Restore != nil && !p.Idempotent() && strings.TrimSpace(p.Restore.Get(p.Name)) != "" && signInField.MatchString(fieldLeaf(p.Name)) {
		return hazard(whatAccount, "the field "+p.Name+" is the name an account signs in with")
	}
	if p.SavesMany {
		return hazard(whatBulk, "")
	}
	kind, raw, fromPage := strings.Cut(p.Source, "@")
	s := Signals{Labels: p.Context, Confirms: p.Confirms, Header: p.Header, Values: map[string]string{},
		PageForm: fromPage && (kind == "form" || kind == "rendered-form")}
	// A setting the form is tested without (heldAlone).
	if s.PageForm && p.Method != http.MethodGet && p.Method != http.MethodHead {
		if what, w := match(words(p.Name), forStateNames, false); what != "" {
			return hazard(what, w)
		}
	}
	for k, vs := range p.Body {
		s.Names = append(s.Names, k)
		if len(vs) > 0 && isActionParam(k) {
			s.Values[k] = vs[0]
		}
	}
	sort.Strings(s.Names)
	if len(p.JSON) > 0 {
		jsonSignals(p.JSON, &s)
	}
	if h := HazardOf(p.Method, p.URL, s); h.Found() {
		return h
	}
	// A form's point: the page it's on (see PageFormHazard).
	if s.PageForm || (fromPage && kind == "script-path") {
		if page, err := url.Parse(raw); err == nil {
			return onSettingsPage(p.Method, page)
		}
	}
	return Hazard{}
}

// RequestHazard assesses a request captured as sent: its method, URL,
// content type, body, and headers.
func RequestHazard(method string, u *url.URL, contentType, body string, header http.Header) Hazard {
	s := Signals{Header: header, Values: map[string]string{}}
	mt, _, _ := mime.ParseMediaType(contentType)
	switch {
	case mt == "application/x-www-form-urlencoded":
		if form, err := url.ParseQuery(body); err == nil {
			for k, vs := range form {
				s.Names = append(s.Names, k)
				if len(vs) > 0 && isActionParam(k) {
					s.Values[k] = vs[0]
				}
			}
			sort.Strings(s.Names)
		}
	case strings.HasSuffix(mt, "json"):
		jsonSignals([]byte(body), &s)
	}
	return HazardOf(method, u, s)
}

// jsonSignals reads a JSON body's top-level keys, its action parameters'
// values, and a GraphQL operation.
func jsonSignals(body []byte, s *Signals) {
	var obj map[string]any
	if json.Unmarshal(body, &obj) != nil {
		return
	}
	if q, ok := obj["query"].(string); ok {
		if _, vars := obj["variables"]; vars || strings.Contains(q, "{") {
			s.GraphQL = q
			if name, ok := obj["operationName"].(string); ok && strings.HasPrefix(strings.TrimSpace(q), "mutation") {
				s.Labels = append(s.Labels, name)
			}
			return
		}
	}
	for k, v := range obj {
		s.Names = append(s.Names, k)
		if str, ok := v.(string); ok && isActionParam(k) {
			s.Values[k] = str
		}
	}
	sort.Strings(s.Names)
}

// registerWords say a form makes an account (where a new password and its
// confirmation don't change one).
var registerWords = regexp.MustCompile(`(?i)sign[-_ ]?up|register|registration|create[-_ ]?(?:an[-_ ]|your[-_ ])?account|join|enrol`)

func registers(u *url.URL, labels []string) bool {
	text := strings.Join(labels, " ")
	if u != nil {
		text += " " + u.Path
	}
	return registerWords.MatchString(text)
}

// signsIn reports whether a form's action parameter says it signs in
// (cmd=login): one with two password fields then sends the password twice,
// as typed and encoded (D-Link's NAS: pwd and pre_pwd), and changes neither.
func signsIn(values map[string]string) bool {
	for k, v := range values {
		if isActionParam(k) && signInAction.MatchString(v) {
			return true
		}
	}
	return false
}

var signInAction = regexp.MustCompile(`(?i)^(?:do[-_]?)?(?:log[-_]?[io]n|sign[-_]?in)$`)

// passwordField names a field holding a password: password, passwd, pass,
// pwd, alone or with a qualifier (password_new, user[password], pass2).
var passwordField = regexp.MustCompile(`(?i)(?:^|[-_\[]|plain|new|old|current|confirm|repeat)pass(?:word|wd|phrase)?(?:$|[-_\[\]]|\d$)|(?:^|[-_\[])pwd(?:$|[-_\[\]])`)

// FormHazard assesses submitting an HTML form with its default values.
func FormHazard(f htmlx.Form) Hazard {
	s := Signals{Labels: f.Labels, Confirms: f.Confirms, Values: map[string]string{}, PageForm: true}
	for _, fld := range f.Fields {
		if fld.Type == "submit" || fld.Type == "image" || fld.Type == "button" || fld.Type == "reset" {
			continue // their names and values are in the labels
		}
		s.Names = append(s.Names, fld.Name)
		if isActionParam(fld.Name) {
			s.Values[fld.Name] = fld.Value
		}
	}
	if h := HazardOf(f.Method, f.Action, s); h.Found() {
		return h
	}
	if formintent.SavesMany(f) {
		return hazard(whatBulk, "")
	}
	return Hazard{}
}

// PageFormHazard is FormHazard for a form on page: a form on a resource's
// settings page is the resource's settings, whatever it posts to (Redmine's
// /projects/lab/settings, whose forms PATCH /projects/lab: its modules,
// trackers, and members).
func PageFormHazard(page *url.URL, f htmlx.Form) Hazard {
	if h := FormHazard(f); h.Found() {
		return h
	}
	return onSettingsPage(f.Method, page)
}

// onSettingsPage holds a request other than GET made from a resource's or
// the admin area's settings page.
func onSettingsPage(method string, page *url.URL) Hazard {
	if page == nil || method == "" || strings.EqualFold(method, http.MethodGet) || strings.EqualFold(method, http.MethodHead) {
		return Hazard{}
	}
	if w := resourceSettings(page.Path); w != "" {
		return hazard(whatAdmin, "a form on "+w+" page")
	}
	return Hazard{}
}

// HeaderOf converts a captured request's headers.
func HeaderOf(m map[string]string) http.Header {
	h := http.Header{}
	for k, v := range m {
		h.Set(k, v)
	}
	return h
}

// isSlug reports whether a path segment is a slug (a title, its words
// joined by hyphens or underscores: how-to-delete-your-account), which is
// content, not an action. A run of words without separators is a
// controller's action, however long (nopCommerce's
// /Admin/Plugin/UninstallAndDeleteUnusedPlugins, which a scan sent payloads
// to, uninstalling plugins).
func isSlug(seg string, ws []string) bool {
	return len(ws) > maxSegmentWords && strings.ContainsAny(seg, "-_+ ")
}

// slugTarget reports whether a path ends in a slug.
func slugTarget(p string) bool {
	segs := strings.FieldsFunc(p, func(r rune) bool { return r == '/' })
	if len(segs) == 0 {
		return false
	}
	last := strings.TrimSuffix(segs[len(segs)-1], path.Ext(segs[len(segs)-1]))
	return isSlug(last, words(last))
}

// lockoutField is a field (its last name part, separators removed) that
// forces a new password or switches an account off.
var lockoutField = regexp.MustCompile(`(?i)^(?:requires?passwordreset|requirespasswordchange|requirepasswordchange|` +
	`mustchangepassword|forcepasswordchange|forcepasswordreset|passwordresetrequired|passwordchangerequired|` +
	`passwordexpired|pwreset|enabled|active|isactive|locked|islocked|disabled|suspended|banned|blocked)$`)

// signInField is a field (its last name part, separators removed) that
// holds the name an account signs in with.
var signInField = regexp.MustCompile(`^(?:user|login|account)name$|^(?:login|userlogin|uname)$`)

// fieldLeaf is a field name's last part, without separators: user_edit[
// requiresPasswordReset] is requirespasswordreset, must_change_password
// mustchangepassword.
func fieldLeaf(name string) string {
	if i := strings.LastIndexByte(strings.TrimSuffix(name, "]"), '['); i >= 0 {
		name = name[i+1:]
	}
	name = strings.TrimSuffix(name, "]")
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		name = name[i+1:]
	}
	return strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(name))
}
