// Package apisample picks plausible values for API arguments by their name
// and format, so a request built from a schema (an MCP tool's, a gRPC
// method's) reaches the code behind it instead of failing validation.
package apisample

import (
	"regexp"
	"strings"
	"unicode"
)

var (
	urlName   = regexp.MustCompile(`(?i)(^|_)(url|uri|link|href|endpoint|webhook|callback|feed|site)s?($|_)|Url$|Uri$`)
	pathName  = regexp.MustCompile(`(?i)(^|_)(path|file|filename|dir|directory|folder|doc|document|template|page)s?($|_)|Path$|File$`)
	hostName  = regexp.MustCompile(`(?i)(^|_)(host|hostname|domain|server|ip|address)($|_)|Host$`)
	emailName = regexp.MustCompile(`(?i)e-?mail`)
	idName    = regexp.MustCompile(`(?i)(^|_)id$|Id$`)
	// searchName is a search's argument: "e", the commonest letter, finds
	// something in nearly any collection, so a condition injected into the
	// search changes what comes back.
	searchName = regexp.MustCompile(`(?i)^(q|query|search|term|terms|keyword|keywords|filter|pattern|text_query|search_term)$`)
)

// String is a value for an API argument of the given name and format: a
// URL for url, an address for email, a path for path, "1" for an id, "e"
// for a search, else "test".
func String(name, format string) string {
	switch {
	case format == "uri" || format == "url" || urlName.MatchString(name):
		return "https://example.com/"
	case format == "email" || emailName.MatchString(name):
		return "user@example.com"
	case format == "date":
		return "2026-01-01"
	case format == "date-time":
		return "2026-01-01T00:00:00Z"
	case format == "hostname" || hostName.MatchString(name):
		return "example.com"
	case pathName.MatchString(name):
		return "README.md"
	case idName.MatchString(name):
		return "1"
	case searchName.MatchString(name):
		return "e"
	}
	return "test"
}

// destructiveVerbs, writeVerbs, and readVerbs are words in tool names
// (split at case changes, underscores, dashes, dots, and slashes).
var (
	destructiveVerbs = words("delete del remove rm drop purge destroy wipe truncate revoke erase kill terminate shutdown " +
		"uninstall clear flush ban deactivate unsubscribe reset nuke expunge evict detach unlink unregister")
	writeVerbs = words("add create new insert update edit set put post write save send upload submit publish modify change " +
		"rename move copy assign invite register enable start stop restart run exec execute eval deploy install approve " +
		"reject merge close commit push pay charge transfer refund book order buy sell schedule cancel email sms notify message " +
		"reply comment like follow upsert patch apply import sync trigger invoke grant lock unlock archive restore mark " +
		"tag label attach link store record log increment decrement append replace toggle generate issue deposit withdraw " +
		"mint sign request claim complete finish open accept decline subscribe share star fork clone backup migrate " +
		"seed provision scale rollback rotate configure config setup init initialize")
	readVerbs = words("get list search read find fetch show describe query lookup check count view browse download " +
		"explain summarize analyze validate preview resolve inspect status info ping retrieve load stat watch " +
		"batchget export verify compare calculate compute estimate")
)

func words(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

// nameWords splits a tool name into lower-case words: getUserById, get_user,
// get-user, user.get.
func nameWords(name string) []string {
	var out []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.ToLower(string(cur)))
			cur = nil
		}
	}
	rs := []rune(name)
	for i, r := range rs {
		switch {
		case !unicode.IsLetter(r) && !unicode.IsDigit(r):
			flush()
		case unicode.IsUpper(r) && i > 0 && (unicode.IsLower(rs[i-1]) || (i+1 < len(rs) && unicode.IsLower(rs[i+1]) && unicode.IsUpper(rs[i-1]))):
			flush()
			cur = append(cur, r)
		default:
			cur = append(cur, r)
		}
	}
	flush()
	return out
}

// Verbs reports whether a method or tool name (getUserById, get_user,
// user.get) holds a delete verb, a write verb, or starts with a read verb.
func Verbs(name string) (destructive, write, read bool) {
	ws := nameWords(name)
	for i, w := range ws {
		destructive = destructive || destructiveVerbs[w]
		write = write || writeVerbs[w]
		read = read || (i == 0 && readVerbs[w])
	}
	return destructive, write, read
}
