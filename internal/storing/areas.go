package storing

import (
	"bytes"
	"html"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
)

// The map's searches also say what each edit form's requests touch, so
// that checks may test forms with nothing to do with each other side by
// side (engine.Area). Only a form that edits one record, was accepted, and
// is put back after each payload has an area: one that creates makes
// another record each time, listed who knows where.

// minLeft is how long a value left as it is must be to be looked for: a
// shorter one is on any page.
const minLeft = 5

// seenOn is what the searches saw, every page of it (Places keeps some).
type seenOn struct {
	shown map[string]map[string]bool // field key, or left value: paths of the pages with it
	read  map[string]bool            // paths of the pages read
	same  map[string]map[string]bool // submission: actions of the forms holding its values
	over  map[string]map[string]bool // field key: those that then replaced its value
}

// replaces records that sub's field held value before its marker: another
// submission's marker there means they edit the same record, whose pages
// show the later one's.
func (b *mapper) replaces(sub *Submission, field, value string) {
	for _, m := range b.marks {
		if strings.Contains(value, m) {
			other, _, _ := strings.Cut(b.fieldOf[m], "\x00")
			put(&b.seenOn.same, other, sub.Action.Path)
			put(&b.seenOn.over, b.fieldOf[m], fieldKey(sub, field))
		}
	}
}

func put(m *map[string]map[string]bool, k, v string) {
	if *m == nil {
		*m = map[string]map[string]bool{}
	}
	if (*m)[k] == nil {
		(*m)[k] = map[string]bool{}
	}
	(*m)[k][v] = true
}

func (s *seenOn) add(key, pageURL string) {
	if u, err := url.Parse(pageURL); err == nil {
		put(&s.shown, key, u.Path)
	}
}

// page records what a page the server sent holds.
func (s *seenOn) page(b *mapper, ex *httpx.Exchange) {
	at := ex.Request.URL.Path
	if s.read == nil {
		s.read = map[string]bool{}
	}
	s.read[at] = true
	marked := false
	for _, m := range b.marks {
		if bytes.Contains(ex.Body, []byte(m)) {
			put(&s.shown, b.fieldOf[m], at)
			marked = true
		}
	}
	for _, p := range b.plants {
		for _, v := range p.left {
			if len(v) >= minLeft && (bytes.Contains(ex.Body, []byte(v)) || bytes.Contains(ex.Body, []byte(html.EscapeString(v)))) {
				put(&s.shown, "="+v, at)
			}
		}
	}
	if !marked {
		return
	}
	// A form that holds another's values edits the same record.
	_, forms := htmlx.Parse(ex.Request.URL, ex.Body)
	for _, f := range forms {
		if f.Action == nil || f.Method == http.MethodGet {
			continue
		}
		for _, fl := range f.Fields {
			for _, m := range b.marks {
				if strings.Contains(fl.Value, m) {
					sub, _, _ := strings.Cut(b.fieldOf[m], "\x00")
					put(&s.same, sub, f.Action.Path)
				}
			}
		}
	}
}

// areas works out the area of each edit form, and gives them to the checks
// (facts.WriteAreas).
func (b *mapper) areas() {
	b.m.areas = map[string]*engine.Area{}
	byAction := map[string]*engine.Area{}
	unsure := map[string]bool{}
	for _, p := range b.plants {
		if p.sub.Kind != "form" || p.sub.Method == http.MethodGet {
			continue
		}
		action := p.sub.Action.Path
		restored := true
		for _, pt := range p.sub.Points {
			restored = restored && pt.Restore != nil
		}
		// Several forms with one action, or a page that wasn't read again:
		// not known well enough.
		if p.original == nil || !restored || p.refused || byAction[action] != nil || !b.seenOn.read[p.sub.Page.Path] {
			unsure[action] = true
			continue
		}
		a := &engine.Area{Path: action, Same: b.seenOn.same[p.sub.key], Shows: map[string]bool{},
			Answers: map[string]bool{p.sub.Page.Path: true}} // the form again, with its errors
		if p.inline {
			a.Answers[action] = true
		}
		keys := make([]string, 0, len(p.fields)+len(p.left))
		for name := range p.fields {
			keys = append(keys, fieldKey(p.sub, name))
		}
		for _, v := range p.left {
			if v != "" && len(v) < minLeft {
				unsure[action] = true
			}
			keys = append(keys, "="+v)
		}
		for i := 0; i < len(keys); i++ {
			for later := range b.seenOn.over[keys[i]] {
				keys = append(keys, later) // a later marker each time: it ends
			}
		}
		for _, k := range keys {
			for at := range b.seenOn.shown[k] {
				a.Shows[at] = true
			}
		}
		if len(a.Shows) == 0 { // accepted, by its answer, but shown nowhere
			unsure[action] = true
		}
		byAction[action], b.m.areas[p.sub.key] = a, a
	}
	n := 0
	for k, a := range b.m.areas {
		if unsure[a.Path] {
			delete(b.m.areas, k)
			delete(byAction, a.Path)
			continue
		}
		n++
		b.env.Log.Debug("where a form's writes go", "form", a.Path, "same", len(a.Same), "answers", len(a.Answers), "shows", len(a.Shows))
	}
	if n < 2 {
		return
	}
	target := b.env.Target.Host
	engine.Set(b.env.KB, facts.WriteAreas, func(pt inject.Point) *engine.Area {
		if (pt.Location != inject.LocForm && pt.Location != inject.LocMultipart) || pt.Restore == nil || !strings.EqualFold(pt.URL.Host, target) {
			return nil
		}
		return byAction[pt.URL.Path]
	})
}
