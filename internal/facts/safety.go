package facts

import (
	"fmt"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/inject"
)

// maxHeldListed bounds the requests a note names.
const maxHeldListed = 5

// Held collects requests a check left alone because they look destructive
// (inject.Hazard), to note them once.
type Held struct {
	seen map[string]bool
	list []string
}

// Hold reports whether a request with hazard h is left alone: one that
// signs out always is; others are unless the scan was run with
// --destructive. Held requests are recorded, by method and path.
func (hd *Held) Hold(env *engine.Env, method, path string, h inject.Hazard) bool {
	if !h.Found() || (env.Settings.Destructive && !h.SignOut) {
		return false
	}
	if hd.seen == nil {
		hd.seen = map[string]bool{}
	}
	k := strings.ToUpper(method) + " " + path
	if !hd.seen[k] {
		hd.seen[k] = true
		hd.list = append(hd.list, k+" ("+h.String()+")")
		if env.Log != nil {
			env.Log.Debug("held by the safety filter", "request", k, "why", h.String())
		}
	}
	return true
}

// Len is the number of requests held.
func (hd *Held) Len() int { return len(hd.list) }

// Note records the held requests as a note of the check: what was not
// done to them (such as "were not tested").
func (hd *Held) Note(env *engine.Env, what string) {
	if len(hd.list) == 0 {
		return
	}
	list := append([]string(nil), hd.list...)
	sort.Strings(list)
	more := ""
	if len(list) > maxHeldListed {
		more = fmt.Sprintf(", and %d more", len(list)-maxHeldListed)
		list = list[:maxHeldListed]
	}
	how := "; to test them too, on a disposable system, use --destructive"
	if env.Settings.Destructive {
		how = "" // only sign-outs are held
	}
	n := fmt.Sprintf("%d requests look destructive and", len(hd.list))
	if len(hd.list) == 1 {
		n = "1 request looks destructive and"
		what = strings.Replace(what, "were", "was", 1)
		how = strings.Replace(how, "them", "it", 1)
	}
	env.Note(fmt.Sprintf("%s %s: %s%s%s", n, what, strings.Join(list, ", "), more, how))
}

// SafePoints returns the points that are not held (see Held.Hold).
func SafePoints(env *engine.Env, hd *Held, pts []inject.Point) []inject.Point {
	out := pts[:0:0]
	for _, p := range pts {
		if !hd.Hold(env, p.Method, p.URL.Path, p.Hazard()) {
			out = append(out, p)
		}
	}
	return out
}

// AddPoints appends the points to Points, leaving out those that look
// destructive, which it notes as not tested. It returns the number added.
func AddPoints(env *engine.Env, pts ...inject.Point) int {
	var hd Held
	safe := SafePoints(env, &hd, pts)
	engine.Append(env.KB, Points, safe...)
	hd.Note(env, "were not tested")
	return len(safe)
}
