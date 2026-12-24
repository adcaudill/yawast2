package storing

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
)

// Bounds: the submissions planted (each a write to the site), the pages
// searched as the scan's own session and as each other account, the pages
// drawn in the browser as each, and the places kept for a field.
const (
	MaxPlanted      = 150
	maxMapPages     = 300
	maxMapNew       = 150
	maxViewerPages  = 150
	maxViewerNew    = 50
	maxMapAPIs      = 60
	maxMapRendered  = 30
	maxMapExplored  = 20
	maxPlaces       = 20
	maxViewerPlaces = 10
)

// Place is where the site shows what a field stored. Parent is the page
// whose new link led there ("" for a page the crawl knew): where each
// submission makes a page of its own, the next one's is linked there.
type Place struct {
	View
	Parent string
}

// Map says where the site shows what each of its inputs stores: which
// pages, to which of the scan's accounts, and whether the server sends it
// or a script draws it. It is made once, by the first check that asks
// (MapOf), and shared.
type Map struct {
	Buttons []inject.Point // ButtonFormPoints, found while making it
	planted map[string]bool
	places  map[string][]Place
	areas   map[string]*engine.Area // by submission: what an edit form's requests touch (areas.go)
}

func fieldKey(sub *Submission, field string) string { return sub.key + "\x00" + field }

// Submissions are the site's requests that could store something, those
// behind buttons included.
func (m *Map) Submissions(env *engine.Env) []*Submission { return Submissions(env, m.Buttons) }

// Planted reports whether sub was submitted for the map: with no places
// for its fields, the site shows them nowhere the scan can see.
func (m *Map) Planted(sub *Submission) bool { return m != nil && m.planted[sub.key] }

// Places are where sub's field is shown.
func (m *Map) Places(sub *Submission, field string) []Place {
	if m == nil {
		return nil
	}
	return m.places[fieldKey(sub, field)]
}

// Shown reports whether any of sub's fields is shown somewhere.
func (m *Map) Shown(sub *Submission) bool { return len(m.PlacesOf(sub)) > 0 }

// PlacesOf are where any of the subs' fields is shown, each once.
func (m *Map) PlacesOf(subs ...*Submission) []Place {
	if m == nil {
		return nil
	}
	var out []Place
	seen := map[Place]bool{}
	for _, sub := range subs {
		for _, p := range sub.Points {
			for _, pl := range m.places[fieldKey(sub, p.Name)] {
				if !seen[pl] {
					seen[pl] = true
					out = append(out, pl)
				}
			}
		}
	}
	return out
}

// PagesFor are the pages, of places, that viewer (nil: the scan's own
// session) is sent with a value in them, and those that link them.
func PagesFor(places []Place, viewer *Viewer) []*url.URL {
	var out []*url.URL
	seen := map[string]bool{}
	for _, pl := range places {
		if pl.Viewer != viewer || pl.Rendered {
			continue
		}
		for _, s := range []string{pl.URL, pl.Parent} {
			if u, err := url.Parse(s); err == nil && s != "" && !seen[s] {
				seen[s] = true
				out = append(out, u)
			}
		}
	}
	return out
}

type mapMemo struct {
	once sync.Once
	mu   sync.Mutex
	m    *Map
}

var mapKey = engine.NewKey[*mapMemo]("storing.map")

func memo(env *engine.Env) *mapMemo {
	return engine.GetOrInit(env.KB, mapKey, func() *mapMemo { return &mapMemo{} })
}

// MapOf returns the scan's map, making it on the first call: each input
// that can store something is sent once, a plain marker in each field, and
// the site's pages are searched for them. It writes to the site (records a
// form edits are put back), so only checks that write may call it.
func MapOf(ctx context.Context, env *engine.Env) *Map {
	c := memo(env)
	c.once.Do(func() {
		m := makeMap(ctx, env)
		c.mu.Lock()
		c.m = m
		c.mu.Unlock()
	})
	return KnownMap(env)
}

// KnownMap returns the map if a check has had it made, or nil.
func KnownMap(env *engine.Env) *Map {
	c := memo(env)
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.m
}

// plant is a submission sent for the map.
type plant struct {
	sub      *Submission
	fields   map[string]string // each field's marker
	original map[string]string // what an edited record held
	left     []string          // values it holds in fields left as they are (its name)
	inline   bool              // answered with a page, not sent on to one
	refused  bool
}

type mapper struct {
	env     *engine.Env
	m       *Map
	store   *Store
	plants  []*plant
	fieldOf map[string]string // marker: field key
	marks   []string
	follow  []*httpx.Exchange
	// sent counts each marker in the pages the server sent, by view, for
	// telling what a script drew.
	sent map[View]map[string]int
	// inScript are pages with a marker inside a script, for it to draw.
	inScript []string
	noTab    bool
	seenOn   seenOn // for the areas
}

func makeMap(ctx context.Context, env *engine.Env) *Map {
	m := &Map{planted: map[string]bool{}, places: map[string][]Place{}}
	m.Buttons = ButtonFormPoints(ctx, env)
	b := &mapper{env: env, m: m, store: New(env), fieldOf: map[string]string{}, sent: map[View]map[string]int{}}
	for _, sub := range m.Submissions(env) {
		if ctx.Err() != nil || len(b.plants) >= MaxPlanted {
			break
		}
		b.plant(ctx, sub)
	}
	if len(b.marks) == 0 {
		return m
	}
	b.search(ctx, nil)
	b.draw(ctx, nil)
	for _, v := range Viewers(ctx, env) {
		b.search(ctx, v)
		b.draw(ctx, v)
	}
	b.restore(ctx)
	b.areas()
	shown := 0
	for _, pls := range m.places {
		if len(pls) > 0 {
			shown++
		}
	}
	env.Log.Debug("where stored values are shown", "submissions", len(b.plants), "fields", len(b.marks), "shown", shown)
	b.store.Notes("finding where stored values are shown submitted markers", "yw")
	return m
}

// plant submits sub once, a marker of its own in each field it can carry
// one.
func (b *mapper) plant(ctx context.Context, sub *Submission) {
	fields, ok := b.store.Prepare(ctx, sub)
	if !ok {
		return
	}
	p := &plant{sub: sub, fields: map[string]string{}, original: map[string]string{}}
	for _, pt := range sub.Points {
		f, known := fields[pt.Name]
		n := 12
		if f.MaxLength > 0 && f.MaxLength < n {
			n = max(f.MaxLength, 6)
		}
		tok := inject.Token(n)
		value := tok
		switch {
		case Leave(pt, fields):
			if known {
				p.left = append(p.left, f.Value)
			}
			continue
		case sub.Kind == "form" && known && MarkerTypes[f.Type]:
			value = inject.Plausible(f.Type, tok)
		case sub.Kind == "form" && known && !TextTypes[f.Type]:
			continue // a number, a date, a choice
		}
		p.fields[pt.Name] = value
		p.original[pt.Name] = pt.Value
		if known {
			p.original[pt.Name] = f.Value
			b.replaces(sub, pt.Name, f.Value)
		}
		b.fieldOf[tok] = fieldKey(sub, pt.Name)
		b.marks = append(b.marks, tok)
	}
	if len(p.fields) == 0 {
		return
	}
	if !Editing(sub, fields) {
		p.original = nil
	}
	b.plants = append(b.plants, p)
	b.m.planted[sub.key] = true
	exs := b.send(ctx, sub, p.fields)
	p.refused = len(exs) == 0 || exs[0].Response.StatusCode >= 400
	p.inline = !p.refused && exs[0].Response.StatusCode < 300
	b.follow = append(b.follow, exs...)
}

// send submits sub with values (a JSON body, field by field), and returns
// what it led to.
func (b *mapper) send(ctx context.Context, sub *Submission, values map[string]string) []*httpx.Exchange {
	var out []*httpx.Exchange
	if sub.Kind == "json" {
		for _, pt := range sub.Points {
			if v, ok := values[pt.Name]; ok {
				if ex, err := b.store.SendJSON(ctx, pt, v); err == nil {
					out = append(out, ex)
				}
			}
		}
		return out
	}
	ex, after := b.store.Submit(ctx, sub, values)
	for _, e := range []*httpx.Exchange{ex, after} {
		if e != nil {
			out = append(out, e)
		}
	}
	return out
}

// restore puts the records edited back as they were.
func (b *mapper) restore(ctx context.Context) {
	ctx = context.WithoutCancel(ctx)
	var failed []string
	// Last first: a form that edits the same record as one before it held
	// that one's marker.
	for _, p := range slices.Backward(b.plants) {
		if p.original == nil {
			continue
		}
		exs := b.send(ctx, p.sub, p.original)
		if len(exs) == 0 || exs[0].Response.StatusCode >= 400 {
			failed = append(failed, p.sub.String())
		}
	}
	if len(failed) > 0 {
		b.env.Note("finding where stored values are shown couldn't put back the fields it edited through: " +
			strings.Join(SortedUnique(failed), ", ") + "; they hold text starting \"yw\"")
	}
}

// note records that view shows a marker n times.
func (b *mapper) note(v View, mark string, n int) {
	if b.sent[v] == nil {
		b.sent[v] = map[string]int{}
	}
	b.sent[v][mark] = n
}

// add records a place. Another account's is kept only where the scan's own
// session isn't shown the value too.
func (b *mapper) add(mark string, pl Place) {
	k := b.fieldOf[mark]
	mine, theirs := 0, 0
	for _, p := range b.m.places[k] {
		if p.View == pl.View || (pl.Viewer != nil && p.Viewer == nil && p.URL == pl.URL && p.Rendered == pl.Rendered) {
			return
		}
		if p.Viewer == nil {
			mine++
		} else {
			theirs++
		}
	}
	if (pl.Viewer == nil && mine >= maxPlaces) || (pl.Viewer != nil && theirs >= maxViewerPlaces) {
		return
	}
	b.m.places[k] = append(b.m.places[k], pl)
}

// search finds the markers in what the server sends viewer: the pages the
// submissions led to, the ones it knows, and those new since.
func (b *mapper) search(ctx context.Context, viewer *Viewer) {
	opts := RevisitOptions{MaxKnown: maxMapPages, MaxNew: maxMapNew, Skip: b.marks, Accept: PageOrJSON, Viewer: viewer}
	follow := b.follow
	if viewer != nil {
		opts.MaxKnown, opts.MaxNew, follow = maxViewerPages, maxViewerNew, nil
	}
	for _, p := range b.plants {
		if p.sub.Page != nil && viewer == nil {
			opts.Pages = append(opts.Pages, p.sub.Page)
		}
	}
	Revisit(ctx, b.env, follow, opts, func(v Visit) {
		if v.Ex.Response.StatusCode >= 400 || !IsHTML(v.Ex) {
			return
		}
		b.seenOn.page(b, v.Ex)
		var scripts []byte
		inScript := false
		for _, mark := range b.marks {
			n := bytes.Count(v.Ex.Body, []byte(mark))
			if n == 0 {
				continue
			}
			b.note(v.View(), mark, n)
			b.add(mark, Place{View: v.View(), Parent: v.Parent})
			if scripts == nil {
				scripts = bytes.Join(scriptText.FindAll(v.Ex.Body, -1), nil)
			}
			inScript = inScript || bytes.Contains(scripts, []byte(mark))
		}
		if inScript && viewer == nil {
			b.inScript = append(b.inScript, v.URL)
		}
	})
}

// scriptText is a script in a page: data in it may be drawn by it.
var scriptText = regexp.MustCompile(`(?is)<script\b.*?</script>`)

// draw finds the markers that a script puts on a page: those the pages'
// API requests answer with, on the pages that make them; those a page
// carries in a script; and, for what was found nowhere, the pages where
// it's likeliest.
func (b *mapper) draw(ctx context.Context, viewer *Viewer) {
	if b.noTab || ctx.Err() != nil {
		return
	}
	queue := append([]string(nil), b.apiPages(ctx, viewer)...)
	if viewer == nil {
		queue = append(queue, b.inScript...)
	}
	sure := len(queue)
	if b.missing() {
		queue = append(queue, b.likely(viewer)...)
	}
	if len(queue) == 0 {
		return
	}
	r, err := openRenderer(ctx, b.env, viewer)
	if err != nil {
		b.noTab = viewer == nil
		if viewer == nil && sure > 0 {
			b.env.Note("stored values come back to the site's scripts, which draw them; the pages weren't drawn to see how (" +
				err.Error() + ")")
		}
		return
	}
	defer r.close()
	done := map[string]bool{}
	explored := 0
	for i, u := range queue {
		if ctx.Err() != nil || len(done) >= maxMapRendered {
			return
		}
		if done[u] {
			continue
		}
		if i >= sure {
			if !b.missing() || explored >= maxMapExplored {
				return
			}
			explored++
		}
		done[u] = true
		ex, err := r.render(ctx, u)
		if err != nil {
			b.env.Log.Debug("a page wasn't drawn", "url", u, "err", err)
			continue
		}
		sent := b.sent[View{URL: u, Viewer: viewer}]
		for _, mark := range b.marks {
			if bytes.Contains(ex.Body, []byte(mark)) {
				b.seenOn.add(b.fieldOf[mark], u)
			}
			if bytes.Count(ex.Body, []byte(mark)) > sent[mark] {
				b.add(mark, Place{View: View{URL: u, Viewer: viewer, Rendered: true}})
			}
		}
	}
}

// missing reports whether a field's marker was found nowhere yet.
func (b *mapper) missing() bool {
	for _, k := range b.fieldOf {
		if len(b.m.places[k]) == 0 {
			return true
		}
	}
	return false
}

// apiPages are the pages whose scripts' API requests answer viewer with a
// marker.
func (b *mapper) apiPages(ctx context.Context, viewer *Viewer) []string {
	var out []string
	pagesOf := map[string][]string{}
	var order []string
	for _, r := range engine.Slice(b.env.KB, facts.APIRequests) {
		u, err := url.Parse(r.URL)
		if err != nil || r.Method != http.MethodGet || r.Page == "" || !strings.EqualFold(u.Host, b.env.Target.Host) ||
			(!b.env.Settings.Destructive && inject.HazardOf(http.MethodGet, u, inject.Signals{}).Found()) {
			continue
		}
		if pagesOf[r.URL] == nil {
			order = append(order, r.URL)
		}
		pagesOf[r.URL] = append(pagesOf[r.URL], r.Page)
	}
	for i, u := range order {
		if i >= maxMapAPIs || ctx.Err() != nil {
			break
		}
		ex, err := get(ctx, b.env, viewer, u)
		if err != nil || ex.Response.StatusCode >= 400 {
			continue
		}
		for _, mark := range b.marks {
			if bytes.Contains(ex.Body, []byte(mark)) {
				out = append(out, pagesOf[u]...)
				break
			}
		}
	}
	return b.onSite(out)
}

// likely are the pages a script may draw a stored value on, likeliest
// first: a single-page application's routes, the forms' own pages, those
// the submissions led to, and other pages with scripts.
func (b *mapper) likely(viewer *Viewer) []string {
	var out []string
	for _, r := range engine.Slice(b.env.KB, facts.ClientRoutes) {
		out = append(out, r.URL.String())
	}
	pages := facts.SortedPages(b.env.KB)
	if viewer != nil {
		pages = viewer.Pages
	} else {
		var forms []string
		for _, p := range b.plants {
			if p.sub.Page != nil && p.sub.Kind == "form" {
				forms = append(forms, p.sub.Page.String())
			}
		}
		out = append(forms, out...)
		pages = append(append([]*httpx.Exchange(nil), b.follow...), pages...)
	}
	for _, ex := range pages {
		if ex.Request.Method == http.MethodGet && ex.Response.StatusCode < 300 && IsHTML(ex) && bytes.Contains(bytes.ToLower(ex.Body), []byte("<script")) {
			out = append(out, ex.Request.URL.String())
		}
	}
	return b.onSite(out)
}

// onSite is us without repeats, other hosts, or a URL that holds a marker
// itself.
func (b *mapper) onSite(us []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range us {
		u, err := url.Parse(s)
		if err != nil || seen[s] || !strings.EqualFold(u.Host, b.env.Target.Host) {
			continue
		}
		seen[s] = true
		held := false
		for _, m := range b.marks {
			held = held || strings.Contains(s, m)
		}
		if !held {
			out = append(out, s)
		}
	}
	return out
}
