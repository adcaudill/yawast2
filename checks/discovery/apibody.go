package discovery

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/apisample"
	"github.com/adcaudill/yawast2/internal/inject"
)

// fieldError is what an API's answer says of one field of the body it was
// sent, wherever in the body that is.
type fieldError struct {
	path    []any // names, and indexes of lists
	missing bool
	uuid    bool // wanted: a UUID
}

var (
	missingField = regexp.MustCompile(`(?i)\bmissing\b|\b(?:field|is) required\b|\bcan(?:'t|not) be (?:blank|null|empty)\b`)
	wantsUUID    = regexp.MustCompile(`(?i)\b[ug]uid`)
	anUUID       = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	fieldPath    = regexp.MustCompile(`^(?:\$\.)?[A-Za-z_]\w*(?:\.\w+|\[\d+\])+$`)
)

// fieldErrors are the errors that give a field's place in the body:
// FastAPI's {"loc": ["body", "food", "id"], "msg": ...}, and the keys of
// Laravel and ASP.NET ({"items.0.name": [...]}, {"$.food.id": [...]}).
func fieldErrors(body []byte) []fieldError {
	var ans any
	if json.Unmarshal(body, &ans) != nil {
		return nil
	}
	var out []fieldError
	var walk func(x any, depth int)
	walk = func(x any, depth int) {
		if depth > 8 || len(out) >= 200 {
			return
		}
		switch t := x.(type) {
		case []any:
			for _, el := range t {
				walk(el, depth+1)
			}
		case map[string]any:
			if loc, ok := t["loc"].([]any); ok {
				if len(loc) < 2 || loc[0] != "body" {
					return
				}
				e := fieldError{}
				for _, el := range loc[1:] {
					if n, ok := el.(float64); ok {
						el = int(n)
					}
					e.path = append(e.path, el)
				}
				said := fmt.Sprint(t["type"], " ", t["msg"])
				e.missing, e.uuid = missingField.MatchString(said), wantsUUID.MatchString(said)
				out = append(out, e)
				return
			}
			for k, val := range t {
				if !fieldPath.MatchString(k) {
					walk(val, depth+1)
					continue
				}
				e := fieldError{}
				k = strings.NewReplacer("[", ".", "]", "").Replace(strings.TrimPrefix(k, "$."))
				for _, s := range strings.Split(k, ".") {
					if n, err := strconv.Atoi(s); err == nil {
						e.path = append(e.path, n)
					} else {
						e.path = append(e.path, s)
					}
				}
				said := fmt.Sprint(val)
				e.missing, e.uuid = missingField.MatchString(said), wantsUUID.MatchString(said)
				out = append(out, e)
			}
		}
	}
	walk(ans, 0)
	return out
}

// place is a field of a body: the object that holds it, its name, and the
// path to it as the body has it.
type place struct {
	in   map[string]any
	name string
	path []any
}

// locate is where a path leads in doc. Parts of it that aren't in the body
// are passed over: pydantic names the type it tried ("food",
// "IngredientFood", "id").
func locate(doc map[string]any, p []any) (place, bool) {
	var cur any = doc
	var at []any
	for i, el := range p {
		switch t := cur.(type) {
		case map[string]any:
			k, ok := el.(string)
			if !ok {
				continue
			}
			x, there := t[k]
			if i == len(p)-1 {
				return place{t, k, append(at, k)}, true
			}
			if there {
				cur, at = x, append(at, k)
			}
		case []any:
			n, ok := el.(int)
			if !ok {
				continue
			}
			if n >= len(t) {
				return place{}, false
			}
			cur, at = t[n], append(at, n)
		default:
			// Its value is wrong as a whole: the field is the last one found.
			return holder(doc, at)
		}
	}
	return holder(doc, at)
}

// holder is the last named field on a path that is in doc.
func holder(doc map[string]any, at []any) (place, bool) {
	for i := len(at) - 1; i >= 0; i-- {
		k, ok := at[i].(string)
		if !ok {
			continue
		}
		var cur any = doc
		for _, el := range at[:i] {
			switch e := el.(type) {
			case string:
				m, _ := cur.(map[string]any)
				cur = m[e]
			case int:
				l, _ := cur.([]any)
				if e >= len(l) {
					return place{}, false
				}
				cur = l[e]
			}
		}
		m, ok := cur.(map[string]any)
		return place{m, k, at[:i+1]}, ok
	}
	return place{}, false
}

// ownID reports whether a path is the ID of the record the body describes,
// rather than of one it refers to.
func ownID(p []any) bool {
	k, _ := p[len(p)-1].(string)
	return len(p) == 1 && (squash(k) == "id" || squash(k) == "uuid")
}

// correct changes the fields the errors name, in doc, and reports whether
// it changed any: to a value a record holds, one of a record of the kind
// the field refers to, or a new UUID, one at each call; a field with none
// left to try is taken out, and one the API misses put back. guessed gets
// the top-level fields it gave a value.
func (v *apiValues) correct(o *apiOp, doc, sample map[string]any, near []map[string]any, errs []fieldError, tried map[string]int, guessed map[string]bool) bool {
	changed := false
	seen := map[string]bool{}
	for _, e := range errs {
		at, ok := locate(doc, e.path)
		if !ok {
			continue
		}
		key := fmt.Sprint(at.path)
		if seen[key] {
			continue // a union's, once for each type
		}
		seen[key] = true
		_, there := at.in[at.name]
		// Whether any of the field's errors asks for a UUID.
		uuid := slices.ContainsFunc(errs, func(x fieldError) bool {
			p, ok := locate(doc, x.path)
			return ok && x.uuid && fmt.Sprint(p.path) == key
		})
		var alts []any
		add := func(s string, was any) {
			if s == "" || uuid && !anUUID.MatchString(s) || there && fmt.Sprint(at.in[at.name]) == s ||
				slices.ContainsFunc(alts, func(a any) bool { return fmt.Sprint(a) == s }) {
				return
			}
			alts = append(alts, was)
		}
		for _, s := range v.references(at.path) {
			add(s, s)
		}
		if !ownID(at.path) && squash(at.name) != "id" {
			for _, s := range v.known(near, at.name) {
				add(s, asWas(s, near, v.items, at.name))
			}
		} else if ownID(at.path) && len(near) > 0 && v.mine(o) {
			if x, ok := field(near[0], at.name); ok {
				add(scalar(x), x)
			}
		}
		if uuid {
			s := newUUID()
			add(s, s)
		}
		if x, ok := field(sample, at.name); ok && !there && len(at.path) == 1 {
			if s, isString := x.(string); !isString || !uuid && s != "" {
				alts = append(alts, x)
			}
		}
		if s := apisample.String(at.name, ""); s != "test" {
			add(s, s)
		}
		n := tried[key]
		tried[key]++
		switch {
		case n < len(alts):
			at.in[at.name] = alts[n]
			changed = true
			if top, ok := at.path[0].(string); ok {
				guessed[top] = true
			}
		case there:
			delete(at.in, at.name)
			changed = true
		}
	}
	return changed
}

// mine reports whether the operation changes a record the scan made.
func (v *apiValues) mine(o *apiOp) bool {
	i := o.lastParam()
	if i < 0 {
		// At the list's address: by the ID in the body.
		return o.Method != http.MethodPost && slices.ContainsFunc(v.made, func(r madeRecord) bool { return r.list == joined(o.tmpl) })
	}
	return v.own[joined(o.tmpl[:i+1])] != ""
}

// unlisted are the points of a body that is a list of objects, as those of
// its first; nil when it isn't one.
func unlisted(pts []inject.Point) []inject.Point {
	out := slices.Clone(pts)
	for i, p := range out {
		dec := json.NewDecoder(bytes.NewReader(p.JSON))
		dec.UseNumber()
		var l []map[string]any
		if dec.Decode(&l) != nil || len(l) != 1 || l[0] == nil {
			return nil
		}
		b, err := json.Marshal(l[0])
		if err != nil {
			return nil
		}
		out[i].JSON = b
		if len(p.JSONPath) > 0 {
			if n, ok := p.JSONPath[0].(int); !ok || n != 0 {
				return nil
			}
			out[i].JSONPath = p.JSONPath[1:]
		}
	}
	return out
}

// listed puts the bodies unlisted took out back in their lists.
func listed(pts, in []inject.Point) []inject.Point {
	if in == nil {
		return nil
	}
	out := slices.Clone(in)
	for i := range out {
		out[i].JSON = slices.Concat([]byte("["), in[i].JSON, []byte("]"))
		out[i].JSONPath = pts[i].JSONPath
	}
	return out
}

// ofFirst are the errors of a list's first record, by their place in it.
func ofFirst(errs []fieldError) []fieldError {
	var out []fieldError
	for _, e := range errs {
		if len(e.path) < 2 {
			continue
		}
		if n, ok := e.path[0].(int); ok && n == 0 {
			e.path = e.path[1:]
			out = append(out, e)
		}
	}
	return out
}

// references are the IDs of records a field refers to by its name: labelId,
// or the id of an object in label or labels, is that of a record at
// /labels; those the scan made come first. The body's own ID isn't a
// reference: a PUT that names another record would overwrite it.
func (v *apiValues) references(p []any) []string {
	name, _ := p[len(p)-1].(string)
	kind := squash(name)
	switch {
	case kind == "id" || kind == "uuid":
		kind = ""
		for i := len(p) - 2; i >= 0 && kind == ""; i-- {
			if s, ok := p[i].(string); ok {
				kind = squash(s)
			}
		}
	case strings.HasSuffix(kind, "uuid"):
		kind = strings.TrimSuffix(kind, "uuid")
	case strings.HasSuffix(kind, "id"):
		kind = strings.TrimSuffix(kind, "id")
	default:
		return nil
	}
	if len(kind) < 3 {
		return nil
	}
	of := func(list string) bool {
		// /groups/shopping/lists holds shoppinglists, and lists; a
		// recipeCategory is one of /categories.
		last := squash(path.Base(list))
		both := squash(path.Base(path.Dir(list))) + last
		for _, one := range singulars(last) {
			if len(one) >= 3 && strings.HasSuffix(kind, one) {
				return true
			}
		}
		return slices.Contains(singulars(both), kind)
	}
	var out []string
	add := func(m map[string]any) {
		if x, ok := m["id"]; ok {
			if s := scalar(x); s != "" && !slices.Contains(out, s) && len(out) < 2 {
				out = append(out, s)
			}
		}
	}
	for _, r := range v.made {
		if of(r.list) {
			add(r.record)
		}
	}
	for _, l := range v.lists {
		if of(l) {
			for _, m := range v.got[l].items {
				add(m)
			}
		}
	}
	return out
}

// singulars are what one of a list may be called, and the list's own name.
func singulars(list string) []string {
	out := []string{list}
	if s, ok := strings.CutSuffix(list, "ies"); ok {
		return append(out, s+"y")
	}
	if s, ok := strings.CutSuffix(list, "s"); ok {
		out = append(out, s)
	}
	if s, ok := strings.CutSuffix(list, "es"); ok {
		out = append(out, s)
	}
	return out
}

// madeRecord is a record the scan made, and the list it was added to.
type madeRecord struct {
	list   string
	record map[string]any
}

// answered is the record a POST's answer is of: a JSON object; or its ID
// alone ("banana-bread", 12), or in the Location.
func answered(ex *http.Response, body []byte) map[string]any {
	if m := decodeObject(body); m != nil {
		return m
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.UseNumber()
	var x any
	if dec.Decode(&x) == nil {
		if s := scalar(x); s != "" && len(s) <= 200 && !strings.ContainsAny(s, " /\n") {
			return map[string]any{"id": x, "slug": x}
		}
	}
	if loc := ex.Header.Get("Location"); loc != "" {
		if s := path.Base(strings.SplitN(loc, "?", 2)[0]); s != "." && s != "/" {
			return map[string]any{"id": s, "slug": s}
		}
	}
	return nil
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}
