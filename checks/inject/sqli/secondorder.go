package sqli

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/needle"
	"github.com/adcaudill/yawast2/internal/storing"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(SecondOrder{}) }

const ruleSecondOrder = "inject.sqli.second-order"

// Bounds: the submissions seeded, the pages fetched again (known, and new
// since the crawl), and the edit forms toggled to confirm what changed.
const (
	maxSecondOrderSubs   = 40
	maxSecondOrderPages  = 150
	maxSecondOrderNew    = 50
	maxSecondOrderViewer = 50 // as each other account
	maxSecondOrderToggle = 12
)

// SecondOrder finds second-order SQL injection: a value stored safely, then
// read back and put in SQL unsafely by another page or request (a display
// name in a later query, an address an admin report filters by). The page
// that stores shows nothing; the flaw is wherever the value is used, which
// may be any page.
//
//  1. The site's pages (the crawled ones, and the forms' own) are fetched,
//     before anything is stored.
//  2. Each input that can store is sent once, each text field holding
//     m'm"m: a marker of its own after each quote (an address field gets
//     m'm@example.com, a URL field https://example.com/m'm), a value with
//     an apostrophe and a quote as people's names and text have.
//  3. The pages are fetched again (and the pages the submissions led to,
//     and new links on them). A database error that wasn't there before,
//     with a seed's marker by it (MySQL's "near 'm"m'", PostgreSQL's "at or
//     near", SQL Server's "after the character string"), names the input
//     whose value broke that page's SQL: certain.
//  4. Forms that edit a record (their fields filled in) are switched
//     between the seed and the same value with each quote written twice
//     (valid SQL inside either kind of quote), twice: a page that differs with
//     the seed (an error, a 500, an empty list) and comes back with the
//     doubled value is using the value in SQL, error message or not. A
//     form with several fields is narrowed to the field. The edited fields
//     are put back as they were.
//
// Nothing is stored that ends a statement or widens it (no comment, no OR,
// no second statement), nor anything that would slow every page that uses
// it: the seeds are ordinary text with quotes. A page that started failing
// after submissions to forms that only create records (a comment), where
// no marker names the input, is noted as a lead rather than reported.
type SecondOrder struct{}

func (SecondOrder) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.sqli.second-order",
		Name: "Second-order SQL injection",
		Description: "Stores text with quotes and a marker through each input that stores, then fetches the site's " +
			"pages again for database errors naming the marker; forms that edit a record are switched between the " +
			"quotes and the quotes doubled to confirm, and put back.",
		Phase:         engine.PhaseStore,
		Intrusiveness: engine.Intrusive,
		Escalates: []engine.Escalation{{Level: engine.Dangerous, Adds: "With --oob: SQL that makes the database look up a " +
			"host, stored through each input and left there, so a use the scan never sees (a nightly job, an admin " +
			"report) is reported when its lookup comes."}},
		Tags:  []string{"injection", "sqli", "stored"},
		Rules: []string{ruleSecondOrder},
	}
}

// soSeed is a value stored through one field.
type soSeed struct {
	sub      *storing.Submission
	point    inject.Point
	marker   string
	value    string // the seed: quotes, each followed by the marker
	balanced string // each quote doubled
	original string // the field's value before (edit forms)
	maxLen   int    // the field's maxlength (0: none)
}

// soSub is a submission seeded, and whether it edits one record (so it can
// be switched, and put back) or creates one each time.
type soSub struct {
	sub   *storing.Submission
	seeds []*soSeed
	edit  bool
	first *httpx.Exchange // the seeding submission's response
}

type soRun struct {
	env   *engine.Env
	store *storing.Store
	subs  []*soSub
	strip []string                  // every value stored, to leave out of comparisons
	shown map[string]*regexp.Regexp // each marker's value as pages show it (withoutSeeds)
	// restored says the edit forms were put back (once).
	restored bool
}

func (SecondOrder) Run(ctx context.Context, env *engine.Env) error {
	// Where each field is shown, and to which accounts (shared): those
	// pages first, then the others, as a value may be used in SQL by a page
	// that never shows it.
	shown := storing.MapOf(ctx, env)
	subs := shown.Submissions(env)
	if len(subs) == 0 {
		return nil
	}
	r := &soRun{env: env, store: storing.New(env)}
	places := shown.PlacesOf(subs...)
	pages := storing.PagesFor(places, nil)
	for _, s := range subs {
		pages = append(pages, s.Page)
	}
	viewers := storing.Viewers(ctx, env)
	// revisit fetches the pages as the scan's session, then as each other
	// account.
	revisit := func(followUps []*httpx.Exchange, opts storing.RevisitOptions, visit func(storing.Visit)) {
		opts.MaxKnown, opts.Accept, opts.Pages = maxSecondOrderPages, storing.PageOrJSON, pages
		storing.Revisit(ctx, env, followUps, opts, visit)
		for _, v := range viewers {
			opts.Viewer, opts.MaxKnown, opts.Pages = v, maxSecondOrderViewer, storing.PagesFor(places, v)
			storing.Revisit(ctx, env, nil, opts, visit)
		}
	}

	// 1. The pages, before anything is stored.
	base := map[storing.View]*httpx.Exchange{}
	revisit(nil, storing.RevisitOptions{}, func(v storing.Visit) { base[v.View()] = v.Ex })

	// 2. Seed.
	var followUps []*httpx.Exchange
	var markers []string
	for _, sub := range subs {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if len(r.subs) >= maxSecondOrderSubs {
			break
		}
		ss, exs := r.seed(ctx, sub)
		if ss == nil {
			continue
		}
		r.subs = append(r.subs, ss)
		followUps = append(followUps, exs...)
		for _, sd := range ss.seeds {
			markers = append(markers, sd.marker)
			r.strip = append(r.strip, sd.value, sd.balanced, sd.original)
		}
	}
	if len(r.subs) == 0 {
		r.store.Notes("second-order SQL injection testing stored text with quotes", "yw")
		return nil
	}
	defer r.restore(ctx)

	// 3. The pages again: errors with a seed's marker by them.
	seeded := map[storing.View]*httpx.Exchange{}
	var order []storing.View
	revisit(followUps, storing.RevisitOptions{MaxNew: maxSecondOrderNew, Skip: markers}, func(v storing.Visit) {
		seeded[v.View()] = v.Ex
		order = append(order, v.View())
	})
	reported := map[*soSeed]bool{}
	unexplained := map[storing.View]bool{}
	for _, u := range order {
		ex := seeded[u]
		if !newError(ex, base[u]) {
			continue
		}
		sd, hit := r.named(ex)
		if sd == nil {
			unexplained[u] = true
			continue
		}
		if !reported[sd] {
			reported[sd] = true
			env.Emit(r.finding(sd, "error-based", finding.ConfidenceCertain, ex, nil, hit,
				"a database error at this page quotes the marker stored through the field"))
		}
	}

	// 4. Edit forms: switch between the seed and the doubled quotes.
	var edits []*soSub
	for _, ss := range r.subs {
		if ss.edit && !allReported(ss, reported) {
			edits = append(edits, ss)
		}
	}
	if len(edits) > 0 && ctx.Err() == nil {
		r.toggleAll(ctx, edits, order, seeded, base, reported, unexplained)
	}

	if len(unexplained) > 0 {
		var us []string
		for u := range unexplained {
			us = append(us, u.String())
		}
		sort.Strings(us)
		env.Note("pages that started failing (a database error or a server error) after text with quotes was stored, " +
			"not traced to one input (forms that create records can't be switched back to tell): " +
			strings.Join(us, ", ") + "; worth checking by hand for second-order SQL injection")
	}
	r.restore(ctx)
	// At --level dangerous, with --oob: expressions that look a host up,
	// stored and left (storedOOB).
	if env.Allows(engine.Dangerous) && env.Settings.OOB != nil && ctx.Err() == nil {
		var us []string
		for _, v := range order {
			if v.Viewer == nil {
				us = append(us, v.URL)
			}
		}
		r.storedOOB(ctx, us)
	}
	r.watch(markers, reported, base)
	r.store.Notes("second-order SQL injection testing stored text with quotes", "yw")
	return nil
}

// watch has the markers looked for at the end of the scan: a stored value
// may be used only later (a job, a report). An error quoting one names its
// field. The records edited were put back, so these are the others'.
func (r *soRun) watch(markers []string, reported map[*soSeed]bool, base map[storing.View]*httpx.Exchange) {
	engine.Append(r.env.KB, storing.Watches, storing.Watch{Marks: markers, Seen: func(_ context.Context, env *engine.Env, v storing.Visit) {
		if !newError(v.Ex, base[v.View()]) {
			return
		}
		if sd, hit := r.named(v.Ex); sd != nil && !reported[sd] {
			reported[sd] = true
			env.Emit(r.finding(sd, "error-based", finding.ConfidenceCertain, v.Ex, nil, hit,
				"a database error at this page, at the end of the scan, quotes the marker stored through the field"))
		}
	}})
}

// seed submits sub once with a seed in each field that takes text.
func (r *soRun) seed(ctx context.Context, sub *storing.Submission) (*soSub, []*httpx.Exchange) {
	fields, ok := r.store.Prepare(ctx, sub)
	if !ok {
		return nil, nil
	}
	ss := &soSub{sub: sub, edit: storing.Editing(sub, fields)}
	values := map[string]string{}
	for _, p := range sub.Points {
		f, known := fields[p.Name]
		// An id is a reference, left as it is; but an empty text field named
		// like one (DVWA's session-input.php asks for an id to look up) is
		// what the visitor types, and SQL may use it later.
		typedID := known && storing.TextTypes[f.Type] && f.Type != "" && f.Value == "" && storing.IDField.MatchString(p.Name)
		if storing.Leave(p, fields) && !typedID {
			continue
		}
		kind := "text"
		switch {
		case sub.Kind == "form" && known && f.Type == "email":
			kind = "email"
		case sub.Kind == "form" && known && f.Type == "url":
			kind = "url"
		case sub.Kind == "form" && known && !storing.TextTypes[f.Type]:
			continue // a number, a date, a choice
		}
		sd := newSeed(kind, f.MaxLength)
		if sd == nil {
			continue
		}
		sd.sub, sd.point, sd.maxLen = sub, p, f.MaxLength
		if known {
			sd.original = storing.Original(sub, f)
		} else {
			sd.original = p.Value
		}
		values[p.Name] = sd.value
		ss.seeds = append(ss.seeds, sd)
	}
	if len(ss.seeds) == 0 {
		return nil, nil
	}
	var exs []*httpx.Exchange
	if sub.Kind == "json" {
		for _, sd := range ss.seeds {
			if ex, err := r.store.SendJSON(ctx, sd.point, sd.value); err == nil {
				exs = append(exs, ex)
				if ss.first == nil {
					ss.first = ex
				}
			}
		}
		return ss, exs
	}
	ex, after := r.store.Submit(ctx, sub, values)
	ss.first = ex
	for _, e := range []*httpx.Exchange{ex, after} {
		if e != nil {
			exs = append(exs, e)
		}
	}
	return ss, exs
}

// newSeed makes a seed for a field of kind (text, email, url) that holds
// at most maxLen characters (0: any): the marker after each quote, so the
// part of the value an error quotes holds one. nil when it can't fit.
func newSeed(kind string, maxLen int) *soSeed {
	for _, n := range []int{6, 3} {
		m := "yw" + strings.ToLower(inject.Letters(n))
		var v, b string
		switch kind {
		case "email":
			v, b = m+"'"+m+"@example.com", m+"''"+m+"@example.com"
		case "url":
			v, b = "https://example.com/"+m+"'"+m, "https://example.com/"+m+"''"+m
		default:
			v, b = m+"'"+m+`"`+m, m+"''"+m+`""`+m
			if maxLen > 0 && len(b) > maxLen {
				v, b = m+"'"+m, m+"''"+m
			}
		}
		if maxLen == 0 || len(b) <= maxLen {
			return &soSeed{marker: m, value: v, balanced: b}
		}
	}
	return nil
}

// set submits an edit form with each of its seeds' fields holding what
// pick returns, and reports whether it was accepted.
func (r *soRun) set(ctx context.Context, ss *soSub, pick func(*soSeed) string) bool {
	if ss.sub.Kind == "json" {
		ok := true
		for _, sd := range ss.seeds {
			ex, err := r.store.SendJSON(ctx, sd.point, pick(sd))
			ok = ok && err == nil && ex.Response.StatusCode < 400
		}
		return ok
	}
	values := map[string]string{}
	for _, sd := range ss.seeds {
		values[sd.point.Name] = pick(sd)
	}
	ex, _ := r.store.Submit(ctx, ss.sub, values)
	return ex != nil && ex.Response.StatusCode < 400
}

// restore puts every edit form's fields back as they were.
func (r *soRun) restore(ctx context.Context) {
	if r.restored {
		return
	}
	r.restored = true
	ctx = context.WithoutCancel(ctx)
	var failed []string
	// Last first: one may edit the same record as another before it (a
	// page, and its draft).
	for _, ss := range slices.Backward(r.subs) {
		if ss.edit && !r.set(ctx, ss, func(sd *soSeed) string { return sd.original }) {
			failed = append(failed, ss.sub.String())
		}
	}
	if len(failed) > 0 {
		r.env.Note("second-order SQL injection testing couldn't put back the fields it edited through: " +
			strings.Join(storing.SortedUnique(failed), ", ") + "; they hold text starting \"yw\"")
	}
}

// toggleAll switches every edit form to the doubled quotes, finds the pages
// that differ from how they were with the seeds, then switches each form
// on its own, twice, to see which changes them.
func (r *soRun) toggleAll(ctx context.Context, edits []*soSub, order []storing.View, seeded, base map[storing.View]*httpx.Exchange,
	reported map[*soSeed]bool, unexplained map[storing.View]bool) {
	for _, ss := range edits {
		r.set(ctx, ss, func(sd *soSeed) string { return sd.balanced })
	}
	var candidates []storing.View
	for _, u := range order {
		if ctx.Err() != nil {
			return
		}
		bal, err := u.Fetch(ctx, r.env)
		if err != nil || !storing.PageOrJSON(bal) {
			continue
		}
		if r.differs(seeded[u], bal, base[u]) {
			candidates = append(candidates, u)
		}
	}
	if len(candidates) == 0 {
		return
	}
	for i, ss := range edits {
		if i >= maxSecondOrderToggle || ctx.Err() != nil {
			break
		}
		r.toggle(ctx, ss, candidates, reported, unexplained)
	}
}

// toggle switches one edit form between its seeds and the doubled quotes,
// twice, the others holding doubled quotes, and reports the pages that
// follow: narrowed to the field, where the form has several.
func (r *soRun) toggle(ctx context.Context, ss *soSub, candidates []storing.View, reported map[*soSeed]bool, unexplained map[storing.View]bool) {
	seedOf := func(sd *soSeed) string { return sd.value }
	balOf := func(sd *soSeed) string { return sd.balanced }
	fetch := func(us []storing.View) map[storing.View]*httpx.Exchange {
		out := map[storing.View]*httpx.Exchange{}
		for _, u := range us {
			if ex, err := u.Fetch(ctx, r.env); err == nil && storing.PageOrJSON(ex) {
				out[u] = ex
			}
		}
		return out
	}
	var s1, b1, s2, b2 map[storing.View]*httpx.Exchange
	if !r.set(ctx, ss, seedOf) {
		return
	}
	s1 = fetch(candidates)
	r.set(ctx, ss, balOf)
	b1 = fetch(candidates)
	r.set(ctx, ss, seedOf)
	s2 = fetch(candidates)
	r.set(ctx, ss, balOf)
	b2 = fetch(candidates)
	// A third round, for a page that differs without a database error: a
	// page whose own text changes now and then (a relative time crossing
	// a minute, a list another check added to) can line up with two.
	var s3, b3 map[storing.View]*httpx.Exchange
	third := func() {
		if s3 != nil {
			return
		}
		r.set(ctx, ss, seedOf)
		s3 = fetch(candidates)
		r.set(ctx, ss, balOf)
		b3 = fetch(candidates)
	}
	var follows []storing.View
	for _, u := range candidates {
		if s1[u] == nil || b1[u] == nil || s2[u] == nil || b2[u] == nil {
			continue
		}
		cmp := r.comparer(b1[u], b2[u])
		if !cmp.Same(b1[u], b2[u]) || !r.sameKind(cmp, s1[u], s2[u]) {
			continue
		}
		if newError(s1[u], b1[u]) {
			follows = append(follows, u)
			continue
		}
		if !cmp.Same(s1[u], b1[u]) && !cmp.onlyScanContent(s1[u], b1[u]) {
			third()
			if s3[u] != nil && b3[u] != nil && cmp.Same(b3[u], b1[u]) && !cmp.Same(s3[u], b3[u]) && !cmp.onlyScanContent(s3[u], b3[u]) {
				follows = append(follows, u)
			}
		}
	}
	if len(follows) == 0 {
		return
	}
	// The field: each on its own, where the form has several.
	culprits := ss.seeds
	if len(ss.seeds) > 1 {
		culprits = nil
		for _, sd := range ss.seeds {
			only := sd
			r.set(ctx, ss, func(x *soSeed) string {
				if x == only {
					return x.value
				}
				return x.balanced
			})
			got := fetch(follows[:1])
			u := follows[0]
			if ex := got[u]; ex != nil {
				cmp := r.comparer(b1[u], b2[u])
				if newError(ex, b1[u]) || (!cmp.Same(ex, b1[u]) && !cmp.onlyScanContent(ex, b1[u])) {
					culprits = append(culprits, sd)
				}
			}
		}
		r.set(ctx, ss, balOf)
	}
	for _, sd := range culprits {
		if reported[sd] {
			continue
		}
		reported[sd] = true
		u := follows[0]
		conf, technique := finding.ConfidenceFirm, "toggled"
		why := "the page differs with the quotes stored and comes back with them doubled, twice"
		hit := match(s1[u].Body)
		if hit != nil && (b1[u] == nil || match(b1[u].Body) == nil) {
			conf = finding.ConfidenceCertain
			why = "a database error at this page comes with the quotes stored and goes with them doubled, twice"
		}
		f := r.finding(sd, technique, conf, s1[u], b1[u], hit, why)
		if len(follows) > 1 {
			var also []string
			for _, v := range follows[1:min(len(follows), 6)] {
				also = append(also, v.String())
			}
			f.Evidence.Data["also_used_at"] = strings.Join(also, ", ")
		}
		r.env.Emit(f)
	}
	for _, u := range follows {
		delete(unexplained, u)
	}
}

// differs reports whether a page with the seeds stored differs from the
// same page with the quotes doubled: an error one has, or (where the page
// before seeding agrees with the doubled one, so the page is comparable)
// other content.
func (r *soRun) differs(seeded, bal, base *httpx.Exchange) bool {
	if seeded == nil || bal == nil {
		return false
	}
	if newError(seeded, bal) {
		return true
	}
	if base == nil {
		return false
	}
	cmp := r.comparer(base, bal)
	return cmp.Same(base, bal) && !cmp.Same(seeded, bal)
}

// sameKind reports whether two responses with the seed stored agree: the
// same error, or the same page.
func (r *soRun) sameKind(cmp soComparer, a, b *httpx.Exchange) bool {
	ha, hb := match(a.Body), match(b.Body)
	if (ha == nil) != (hb == nil) {
		return false
	}
	if ha != nil {
		return ha.dbms == hb.dbms && a.Response.StatusCode == b.Response.StatusCode
	}
	return cmp.Same(a, b)
}

// soComparer compares pages without the values the check stored in them,
// however the page writes those.
type soComparer struct {
	r   *soRun
	cmp *inject.Comparer
}

func (r *soRun) comparer(a, b *httpx.Exchange) soComparer {
	return soComparer{r, inject.NewComparer(r.withoutSeeds(a), r.withoutSeeds(b), r.stripAll()...)}
}

// Same is inject.Comparer's.
func (c soComparer) Same(a, b *httpx.Exchange) bool {
	return c.cmp.Same(c.r.withoutSeeds(a), c.r.withoutSeeds(b))
}

func (c soComparer) onlyScanContent(a, b *httpx.Exchange) bool {
	return onlyScanContent(c.r.withoutSeeds(a), c.r.withoutSeeds(b), c.r.stripAll())
}

// withoutSeeds is ex with each stored value cut to its marker, whatever
// the page made of the quotes in it: curly ones (WordPress shows a single
// quote as \u2019, but two as one \u201d, so the doubled value isn't the
// seed with more of the same), escaped, or dropped. Left in, the page
// would differ with the quotes doubled without any SQL.
func (r *soRun) withoutSeeds(ex *httpx.Exchange) *httpx.Exchange {
	body := inject.PlainEntities(string(ex.Body))
	for _, ss := range r.subs {
		for _, sd := range ss.seeds {
			if !strings.Contains(body, sd.marker) {
				continue
			}
			re := r.shown[sd.marker]
			if re == nil {
				re = shownSeed(sd.marker)
				if r.shown == nil {
					r.shown = map[string]*regexp.Regexp{}
				}
				r.shown[sd.marker] = re
			}
			body = re.ReplaceAllLiteralString(body, sd.marker)
		}
	}
	body = derived.ReplaceAllLiteralString(body, "derived")
	out := *ex
	out.Body = []byte(body)
	return &out
}

// derived is what a page makes of a value by hashing it, which differs for
// any two values without SQL: a color (Kimai's avatars), a digest
// (Gravatar's addresses).
var derived = regexp.MustCompile(`(?i)(?:color|background|fill|stroke)["']?\s*[:=]\s*["']?(?:#[0-9a-f]{3,8}\b|(?:rgb|hsl)a?\([^)<>]{1,60}\))|\b(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})\b`)

// shownSeed matches a marker repeated with only quotes between, as pages
// write them: themselves, entities (&#8217; &rsquo; &amp;#39;), escapes
// (\' \u0027 %27), curly, or nothing.
func shownSeed(marker string) *regexp.Regexp {
	return regexp.MustCompile(marker + `(?:(?:['"\\\x60\x{00B4}\x{2018}-\x{201F}\x{2032}\x{2033}]|&(?:amp;)*(?:#\w{2,6}|[a-z]{4,5});|\\u[0-9a-fA-F]{4}|%(?:25)*2[27]){0,8}` + marker + `)+`)
}

// stripAll is every value stored, in its JSON-escaped form too.
func (r *soRun) stripAll() []string {
	out := append([]string(nil), r.strip...)
	for _, v := range r.strip {
		if b, err := json.Marshal(v); err == nil {
			out = append(out, string(b[1:len(b)-1]))
		}
	}
	return out
}

// newError reports whether ex shows a database error, or a server error,
// that before didn't.
func newError(ex, before *httpx.Exchange) bool {
	if ex == nil {
		return false
	}
	after := matchAll(ex.Body)
	prior := map[string]bool{}
	if before != nil {
		prior = matchAll(before.Body)
	}
	for dbms := range after {
		if !prior[dbms] {
			return true
		}
	}
	return ex.Response.StatusCode >= 500 && (before == nil || before.Response.StatusCode < 500)
}

// markerReach is how far from an error's text a seed's marker may be, in
// the page's text, to be what the error quotes.
const markerReach = 300

// named returns the seed whose marker a database error in ex quotes, and
// the error. Markers are lower case.
func (r *soRun) named(ex *httpx.Exchange) (*soSeed, *hit) {
	text := normalize(ex.Body)
	words := needle.NewText(text)
	for _, e := range dbErrors {
		if !e.re.In(words) {
			continue
		}
		for _, loc := range e.re.FindAllStringIndex(text, 5) {
			lo, hi := max(0, loc[0]-markerReach), min(len(text), loc[1]+markerReach)
			// Lower case: Oracle quotes what follows as a keyword, upper
			// case (SQL keyword 'YWABCDEF' is not syntactically valid).
			near := strings.ToLower(text[lo:hi])
			for _, ss := range r.subs {
				for _, sd := range ss.seeds {
					if strings.Contains(near, sd.marker) {
						return sd, &hit{dbms: e.dbms, text: text[loc[0]:loc[1]]}
					}
				}
			}
		}
	}
	return nil, nil
}

func allReported(ss *soSub, reported map[*soSeed]bool) bool {
	for _, sd := range ss.seeds {
		if !reported[sd] {
			return false
		}
	}
	return true
}

// finding reports sd, used unsafely at the page ex shows (with bal, the
// same page with the quotes doubled, where it was switched).
func (r *soRun) finding(sd *soSeed, technique string, conf finding.Confidence, ex, bal *httpx.Exchange, h *hit, why string) finding.Finding {
	ev := ex.Evidence()
	ev.Payload = sd.value
	ev.Label = "Where the stored value is used (" + ex.Request.URL.String() + ")"
	data := map[string]string{
		"technique":    technique,
		"stored_by":    sd.sub.String(),
		"used_at":      ex.Request.URL.String(),
		"stored_value": sd.value,
		"why":          why,
		"status":       strconv.Itoa(ex.Response.StatusCode),
	}
	if h != nil {
		data["dbms"], data["error"] = h.dbms, h.text
		ev.Highlight = h.text
	}
	if bal != nil {
		data["doubled_value"] = sd.balanced
		data["doubled_status"] = strconv.Itoa(bal.Response.StatusCode)
		ev.Related = append(ev.Related, bal.Exchange("The same page with the quotes doubled ("+sd.balanced+")"))
		ev.Diff = inject.DiffLines(bal, ex, r.stripAll()...)
	}
	if first := r.firstOf(sd); first != nil {
		ev.Related = append(ev.Related, first.Exchange("The submission that stored it"))
	}
	ev.Data = data
	return finding.Finding{
		RuleID: ruleSecondOrder, Confidence: conf,
		Location: finding.Location{URL: sd.point.URL.String(), Method: sd.point.Method, Parameter: sd.point.Name,
			ParameterIn: string(sd.point.Location)},
		Evidence: ev,
	}
}

func (r *soRun) firstOf(sd *soSeed) *httpx.Exchange {
	for _, ss := range r.subs {
		if ss.sub == sd.sub {
			return ss.first
		}
	}
	return nil
}

// volatileLine is a line that changes by itself: a relative time ("30
// minutes", "about an hour ago"), or a number alone (a count).
var volatileLine = regexp.MustCompile(`(?i)^(?:(?:about|over|almost|less than)\s+)?(?:a|an|\d+)\s+(?:second|minute|hour|day|week|month|year)s?(?:\s+ago)?(?:</a|</span|</time)?$|^\(?\d+\)?(?:</a|</span)?$`)

// scanMarker is text the scan made up: its markers, and the names of the
// records it created with them.
var scanMarker = regexp.MustCompile(`yw[a-z0-9]{6,}`)

// onlyScanContent reports whether two pages differ only in lines about
// what the scan itself created: a list of the newest or most viewed
// records (BookStack's book sidebar), reshuffled by the scan's own saves
// and visits, with the toggling by chance. A page the stored quotes broke
// loses, or gains, the site's own text.
func onlyScanContent(a, b *httpx.Exchange, strip []string) bool {
	lines := func(ex *httpx.Exchange) map[string]bool {
		body := string(ex.Body)
		for _, v := range strip {
			if v != "" {
				body = strings.ReplaceAll(body, v, "")
			}
		}
		out := map[string]bool{}
		for _, l := range strings.FieldsFunc(body, func(r rune) bool { return r == '\n' || r == '>' }) {
			if l = strings.TrimSpace(l); l != "" {
				out[l] = true
			}
		}
		return out
	}
	la, lb := lines(a), lines(b)
	differ := 0
	for _, pair := range [][2]map[string]bool{{la, lb}, {lb, la}} {
		for l := range pair[0] {
			if pair[1][l] {
				continue
			}
			differ++
			if !scanMarker.MatchString(l) && !volatileLine.MatchString(l) {
				return false
			}
		}
	}
	return differ > 0
}
