package mcpx

import (
	"strings"
	"unicode"
)

// Safety is what calling a tool may do.
type Safety int

// Safeties, from safest.
const (
	// ReadOnly: annotated readOnlyHint, and named like a read. Called at
	// every level.
	ReadOnly Safety = iota
	// Write: anything else that isn't Destructive. Called at the intrusive
	// level, through the safety filter.
	Write
	// Destructive: annotated destructiveHint, or named like a deletion.
	// Never called unless --destructive.
	Destructive
)

func (s Safety) String() string {
	switch s {
	case ReadOnly:
		return "read-only"
	case Write:
		return "write"
	}
	return "destructive"
}

// destructiveVerbs and writeVerbs are words in tool names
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

// Classify says what calling a tool may do. A tool is read-only only when
// the server says so (readOnlyHint) and its name agrees (no write or delete
// verb, though it needn't have a read verb: "weather");
// destructive when the server says so or its name has
// a delete verb; a write otherwise. A tool without annotations is never
// read-only: the specification's defaults are that a tool may change and
// destroy things.
func Classify(t Tool) Safety {
	ws := nameWords(t.Name)
	destructiveName, writeName := false, false
	for _, w := range ws {
		destructiveName = destructiveName || destructiveVerbs[w]
		writeName = writeName || writeVerbs[w]
	}
	a := t.Annotations
	switch {
	case destructiveName:
		return Destructive
	case a != nil && a.DestructiveHint != nil && *a.DestructiveHint && (a.ReadOnlyHint == nil || !*a.ReadOnlyHint):
		return Destructive
	case a != nil && a.ReadOnlyHint != nil && *a.ReadOnlyHint && !writeName:
		return ReadOnly
	}
	return Write
}
