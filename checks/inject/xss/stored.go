package xss

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/storing"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Stored{}) }

const ruleStored = "inject.xss.stored"

// provenStored names the fields stored XSS was confirmed in, which need no
// blind test.
var provenStored = engine.NewKey[[]string]("xss.stored.proven")

// Bounds: the submissions seeded (each a write to the site), the pages
// fetched to find where seeds are shown, and the pages tried per seed.
const (
	maxStoredSubmissions = storing.MaxPlanted
	maxStoredPages       = 300
	maxSinksPerSeed      = 20
	maxStoredNewPages    = 150
)

// Stored finds stored (persistent) cross-site scripting. Where each input
// is shown, and to which of the scan's accounts, is storing.MapOf's, which
// other checks share. Then, in three steps:
//
//  1. Seed: every input that can store something (forms, query strings,
//     JSON bodies) is sent once, each field holding a character-survival
//     probe of its own (or, for typed fields, a marker in a value of their
//     type), one submission per form.
//  2. Find each seed: on the pages the map names, those the submissions
//     lead to, and new links on them, fetched again. A seed on a page
//     fetched afterwards was stored. The probe shows its context and
//     filtering there.
//  3. Confirm: for each input and page, the payloads its filtering lets
//     through are submitted, and the page is fetched to verify them.
//
// What's submitted stays on the site, seen by its visitors, so every
// payload leaves the page working: inert elements and attributes, and
// script strings joined ('+'), never ended. A script that '<' and '/'
// would end is reported from the seed alone, without sending </script>.
// Whether anyone sees it is checked by fetching the page without the
// scan's session. What was seeded is looked for once more at the end of
// the scan (storing.Watch).
type Stored struct{}

func (Stored) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.xss.stored",
		Name: "Stored cross-site scripting",
		Description: "Submits a character-survival probe through each field of each form, query, and JSON body, " +
			"fetches the site's pages again, as each of the scan's accounts and as the browser draws them, to find where " +
			"each is shown and what its filtering lets through, then " +
			"confirms with inert markup that leaves the page working (and, where it shows as text, a Markdown and a " +
			"BBCode link to a javascript: URL); whether anyone sees it is checked without the scan's session. Where a CSV " +
			"export shows a stored value, a formula (=marker) is stored, and reported when the export writes it as it is.",
		Phase:         engine.PhaseWrite, // stores content; after the active checks compare pages
		Intrusiveness: engine.Intrusive,
		Tags:          []string{"injection", "xss", "stored"},
		Rules:         []string{ruleStored, ruleCSV},
	}
}

// seed is a marker submitted through one field.
type seed struct {
	sub   *storing.Submission
	point inject.Point
	probe *inject.Probe // nil: a plain marker (a typed field)
	token string        // what to look for: the probe's canary, or the marker
	// prefix is what a typed field's marker followed (https://example.com/
	// for a URL field): at the start of a URL attribute, the field
	// controls the whole URL.
	prefix string
}

// sink is a page that shows a seed. parent is the page whose new link or
// button led to it ("" for a page the crawl knew).
type sink struct {
	storing.View
	parent string
	ex     *httpx.Exchange
	// parentLinks are the parent's links when the sink was found (without
	// tokens): after another submission, its links not among them are what
	// that submission made.
	parentLinks map[string]bool
}

func (Stored) Run(ctx context.Context, env *engine.Env) error {
	st := &storedRun{env: env, store: storing.New(env), shown: storing.MapOf(ctx, env)}
	subs := st.shown.Submissions(env)
	if len(subs) == 0 {
		return nil
	}
	defer func() {
		if len(st.edited) > 0 {
			env.AtEnd(st.putBack)
		}
	}()
	var seeds []*seed
	var followUps []*httpx.Exchange
	sent := 0
	var seeded []*storing.Submission
	for _, sub := range subs {
		if err := ctx.Err(); err != nil {
			return err
		}
		if sent >= maxStoredSubmissions {
			break // the forms come first; the rest are query strings
		}
		ss, exs := st.seed(ctx, sub, seedFull)
		if len(ss) > 0 {
			sent++ // only submissions sent count (not forms skipped)
			seeded = append(seeded, sub)
		}
		seeds = append(seeds, ss...)
		followUps = append(followUps, exs...)
	}
	subs = seeded
	sinks := st.findSinks(ctx, seeds, followUps)
	// Submissions none of whose seeds were found again: again with the
	// short probe, then with plain markers (a column shorter than the value
	// makes the database refuse the whole row; a server may cap a field
	// the page doesn't). Those the map found nowhere are left at that: its
	// markers are the plainest.
	for _, size := range []seedSize{seedShort, seedPlain} {
		var retry []*seed
		var retryPages []*httpx.Exchange
		for _, sub := range subs {
			if st.shown.Planted(sub) && !st.shown.Shown(sub) {
				continue
			}
			found := false
			for _, sd := range seeds {
				found = found || (sd.sub == sub && len(sinks[sd.token]) > 0)
			}
			if !found && ctx.Err() == nil {
				ss, exs := st.seed(ctx, sub, size)
				retry = append(retry, ss...)
				retryPages = append(retryPages, exs...)
			}
		}
		if len(retry) == 0 {
			break
		}
		for k, v := range st.findSinks(ctx, retry, retryPages) {
			sinks[k] = v
		}
		seeds = append(seeds, retry...)
	}
	var skipped atomic.Int64
	var unproven []*seed
	for _, sd := range seeds {
		if err := ctx.Err(); err != nil {
			return err
		}
		if f := st.exploit(ctx, sd, sinks[sd.token], &skipped); f != nil {
			env.Emit(*f)
			engine.Append(env.KB, provenStored, sd.sub.String()+" "+sd.point.Name)
		} else if sd.probe != nil {
			unproven = append(unproven, sd)
		}
	}
	st.watch(unproven)
	st.testCSV(ctx, seeds)
	st.store.Notes("stored XSS testing submitted test content (markers, then inert markup)", "yw")
	return nil
}

type storedRun struct {
	env    *engine.Env
	store  *storing.Store
	shown  *storing.Map
	edited []*editedRecord
}

// editedRecord is a record a form edits, and its own values.
type editedRecord struct {
	sub *storing.Submission
	own map[string]string
}

// keep remembers the values of the record sub edits, before the first
// change to it.
func (st *storedRun) keep(sub *storing.Submission, fields map[string]htmlx.Field) {
	if sub.Kind != "form" || sub.Points[0].Restore == nil {
		return // makes a record
	}
	if !slices.ContainsFunc(st.edited, func(e *editedRecord) bool { return e.sub == sub }) {
		st.edited = append(st.edited, &editedRecord{sub: sub, own: storing.OwnValues(sub, fields)})
	}
}

// putBack puts the edited records back, the last first, once the scan is
// over: until then a value may be shown somewhere (inject.stored-later).
func (st *storedRun) putBack(ctx context.Context) string {
	var not []string
	for _, e := range slices.Backward(st.edited) {
		if !st.store.PutBack(ctx, e.sub, e.own) {
			not = append(not, e.sub.String())
		}
	}
	if len(not) == 0 {
		return ""
	}
	return "stored XSS testing couldn't put back the records it edited through: " + strings.Join(storing.SortedUnique(not), ", ") +
		`; they hold text starting "yw"`
}

// watch has the seeds that proved nothing looked for at the end of the
// scan: one shown only later (once a moderator let it through) can still
// prove itself.
func (st *storedRun) watch(seeds []*seed) {
	if len(seeds) == 0 {
		return
	}
	w := storing.Watch{}
	for _, sd := range seeds {
		w.Marks = append(w.Marks, sd.token)
	}
	reported := map[*seed]bool{}
	w.Seen = func(ctx context.Context, env *engine.Env, v storing.Visit) {
		if v.Ex.Response.StatusCode >= 400 || !storing.IsHTML(v.Ex) {
			return
		}
		for _, sd := range seeds {
			if reported[sd] || !bytes.Contains(v.Ex.Body, []byte(sd.token)) {
				continue
			}
			sk := sink{View: v.View(), ex: v.Ex}
			for _, r := range findReflections(v.Ex.Body, sd.token) {
				r.surv = sd.probe.Read(v.Ex.Body, r.offset)
				f := seedProof(sd, r, sk)
				if f == nil {
					f = inferred(sd, r, sk)
				}
				if f != nil {
					reported[sd] = true
					later := &storedRun{env: env, store: st.store}
					f = later.finish(ctx, sd, f, sk.View, nil)
					f.Evidence.Data["shown_when"] = "later: not when it was stored, but at the end of the scan"
					env.Emit(*f)
					break
				}
			}
		}
	}
	engine.Append(st.env.KB, storing.Watches, w)
}

// findSinks fetches the pages the map says the seeds' fields are shown on,
// and those the submissions led to (storing.Revisit), and finds every
// seed's.
func (st *storedRun) findSinks(ctx context.Context, seeds []*seed, followUps []*httpx.Exchange) map[string][]sink {
	var skip []string
	var subs []*storing.Submission
	seen := map[*storing.Submission]bool{}
	for _, sd := range seeds {
		skip = append(skip, sd.token)
		if !seen[sd.sub] {
			seen[sd.sub] = true
			subs = append(subs, sd.sub)
		}
	}
	out := map[string][]sink{}
	note := func(sk sink) {
		for _, sd := range seeds {
			if len(out[sd.token]) < maxSinksPerSeed && bytes.Contains(sk.ex.Body, []byte(sd.token)) {
				out[sd.token] = append(out[sd.token], sk)
			}
		}
	}
	places := st.shown.PlacesOf(subs...)
	viewers := []*storing.Viewer{nil}
	for _, pl := range places {
		if !slices.Contains(viewers, pl.Viewer) {
			viewers = append(viewers, pl.Viewer)
		}
	}
	for _, viewer := range viewers {
		opts := storing.RevisitOptions{MaxKnown: maxStoredPages, MaxNew: maxStoredNewPages, Skip: skip, Viewer: viewer, Only: true,
			Pages: storing.PagesFor(places, viewer)}
		follow := followUps
		if viewer != nil {
			follow = nil
		} else {
			for _, sub := range subs {
				opts.Pages = append(opts.Pages, sub.Page)
			}
		}
		storing.Revisit(ctx, st.env, follow, opts, func(v storing.Visit) {
			if v.Ex.Response.StatusCode < 400 {
				note(sink{View: v.View(), parent: v.Parent, ex: v.Ex, parentLinks: v.ParentLinks})
			}
		})
	}
	for _, pl := range places {
		if !pl.Rendered || ctx.Err() != nil {
			continue
		}
		if ex, err := pl.Fetch(ctx, st.env); err == nil {
			note(sink{View: pl.View, ex: ex})
		}
	}
	return out
}

// seedSize is how much a seed holds: the whole probe, the short one, or a
// plain marker.
type seedSize int

const (
	seedFull seedSize = iota
	seedShort
	seedPlain
)

// seed submits sub once with a seed in each field it can carry one, and
// returns the seeds and the pages the submission led to. Each text field
// gets the whole probe, or the short one, or a plain marker, whichever
// fits its maxlength; plain says plain markers everywhere.
func (st *storedRun) seed(ctx context.Context, sub *storing.Submission, size seedSize) ([]*seed, []*httpx.Exchange) {
	var seeds []*seed
	values := map[string]string{}
	fields, ok := st.store.Prepare(ctx, sub)
	if !ok {
		return nil, nil
	}
	for _, p := range sub.Points {
		if storing.Leave(p, fields) {
			continue
		}
		f, known := fields[p.Name]
		maxLen := f.MaxLength
		switch {
		case sub.Kind == "form" && known && storing.MarkerTypes[f.Type]:
			tok := inject.Token(12)
			v := inject.Plausible(f.Type, tok)
			values[p.Name] = v
			prefix, _, _ := strings.Cut(v, tok)
			seeds = append(seeds, &seed{sub: sub, point: p, token: tok, prefix: prefix})
		case sub.Kind != "form" || !known || storing.TextTypes[f.Type]:
			pr := inject.NewProbe()
			if size == seedShort || (maxLen > 0 && len(pr.Payload()) > maxLen) {
				pr = inject.NewProbeOf(inject.ShortProbeChars)
			}
			if size == seedPlain || (maxLen > 0 && len(pr.Payload()) > maxLen) {
				n := 12
				if maxLen > 0 && maxLen < n {
					n = max(maxLen, 6)
				}
				tok := inject.Token(n)
				values[p.Name] = tok
				seeds = append(seeds, &seed{sub: sub, point: p, token: tok})
				continue
			}
			values[p.Name] = pr.Payload()
			seeds = append(seeds, &seed{sub: sub, point: p, probe: &pr, token: pr.Canary})
		}
	}
	if len(seeds) == 0 {
		return nil, nil
	}
	var exs []*httpx.Exchange
	if sub.Kind == "json" {
		for _, sd := range seeds {
			if ex, err := st.store.SendJSON(ctx, sd.point, values[sd.point.Name]); err == nil {
				exs = append(exs, ex)
			}
		}
		return seeds, exs
	}
	st.keep(sub, fields)
	ex, after := st.store.Submit(ctx, sub, values)
	for _, e := range []*httpx.Exchange{ex, after} {
		if e != nil {
			exs = append(exs, e)
		}
	}
	return seeds, exs
}

// exploit confirms stored XSS for one seed at the pages that show it.
func (st *storedRun) exploit(ctx context.Context, sd *seed, sinks []sink, skipped *atomic.Int64) *finding.Finding {
	// Every place the seed is shown, with its context and what the probe
	// showed there. A value shown on many pages (a display name, in the
	// header and on a profile) is shown differently on some.
	type place struct {
		sk sink
		r  reflection
	}
	var places []place
	seen := map[string]bool{}
	for _, sk := range sinks {
		for _, r := range findReflections(sk.ex.Body, sd.token) {
			if sd.probe != nil {
				r.surv = sd.probe.Read(sk.ex.Body, r.offset)
			}
			if sd.prefix != "" && r.kind == ctxAttr && urlAttrs[r.attr] && r.pre == sd.prefix {
				r.kind = ctxURLAttr // a URL field's value is the whole URL
			}
			// The same context escaped the same way is the same template.
			k := r.kind + "|" + r.tag + "|" + r.attr + "|" + r.quote + "|" + r.surv.Summary()
			if sk.Rendered {
				k += "|rendered"
			}
			if r.surv == nil {
				// Nothing known: each page may differ, but a page's other
				// queries (sort orders, view types) are the same template.
				if pu, err := url.Parse(sk.URL); err == nil {
					k += "|" + pu.Path
				}
			}
			if !seen[k] {
				seen[k] = true
				places = append(places, place{sk, r})
			}
		}
	}
	if len(sinks) > 0 {
		var where []string
		for _, pl := range places {
			where = append(where, pl.sk.String()+" "+pl.r.kind+" "+pl.r.surv.Summary())
		}
		st.env.Log.Debug("stored seed shown", "submission", sd.sub.String(), "field", sd.point.Name,
			"sinks", len(sinks), "places", strings.Join(where, "; "))
	}
	// finish completes a finding shown at the page u (the seed's page, or
	// the page a submission made).
	finish := func(f *finding.Finding, v storing.View, submitted *httpx.Exchange) *finding.Finding {
		return st.finish(ctx, sd, f, v, submitted)
	}
	// The seed's own proof, anywhere: free.
	filtered := map[string]bool{} // views whose text is kept as markup, without script
	for _, pl := range places {
		if f := seedProof(sd, pl.r, pl.sk); f != nil && !filtered[pl.sk.String()] {
			f, sub, ok := st.runsScript(ctx, sd, pl.sk, f)
			if !ok {
				filtered[pl.sk.String()] = true
				continue
			}
			return finish(f, pl.sk.View, sub)
		}
	}
	// Payloads, where they're most likely to work first: page text that
	// keeps '<', then attributes, URLs, and scripts. Each is a write, so at
	// most maxStoredPlaces places are tried.
	sort.SliceStable(places, func(i, j int) bool { return placeRank(places[i].r) < placeRank(places[j].r) })
	tried := 0
	for _, pl := range places {
		if tried >= maxStoredPlaces {
			break
		}
		if pl.r.kind == ctxRaw && pl.r.tag == "script" && sd.probe != nil && pl.r.surv.Allows("</") {
			continue // inferred below, without breaking the page's script
		}
		if pl.r.kind == ctxHTML && filtered[pl.sk.String()] {
			continue
		}
		tried++
		var lastSubmit *httpx.Exchange
		shown := ""
		sk := pl.sk
		s := sender{stored: true, formatted: filtered[sk.String()], do: func(payload string) (*httpx.Exchange, error) {
			var ex *httpx.Exchange
			if sd.sub.Kind == "json" {
				var err error
				if ex, err = st.store.SendJSON(ctx, sd.point, payload); err != nil {
					return nil, err
				}
			} else {
				ex, _ = st.store.Submit(ctx, sd.sub, map[string]string{sd.point.Name: payload})
			}
			lastSubmit = ex
			shown = sk.URL
			page, err := st.shownAt(ctx, sk, payload)
			if page != nil {
				status := 0
				if ex != nil {
					status = ex.Response.StatusCode
				}
				st.env.Log.Debug("stored payload", "field", sd.point.Name, "payload", payload, "submit_status", status,
					"shown", bytes.Contains(page.Body, []byte(payload)), "marker_shown", bytes.Contains(page.Body, []byte(payloadMarker.FindString(payload))))
			}
			return page, err
		}}
		if f := confirm(sd.point, pl.r, skipped, s); f != nil {
			if pl.r.kind == ctxHTML {
				var ok bool
				var sub *httpx.Exchange
				if f, sub, ok = st.runsScript(ctx, sd, sk, f); !ok {
					filtered[sk.String()] = true
					continue
				}
				if sub != nil {
					lastSubmit = sub
				}
			}
			return finish(f, storing.View{URL: evidenceURL(f, shown), Viewer: sk.Viewer, Rendered: sk.Rendered}, lastSubmit)
		}
	}
	for _, pl := range places {
		if f := inferred(sd, pl.r, pl.sk); f != nil {
			return finish(f, pl.sk.View, nil)
		}
	}
	// Text a renderer may read as Markdown or BBCode: one link of each to
	// a javascript: URL, where the seed showed as page text.
	for _, pl := range places {
		if sd.probe == nil || pl.r.kind != ctxHTML {
			continue
		}
		if f, sub := st.tryMarkup(ctx, sd, pl.sk); f != nil {
			return finish(f, pl.sk.View, sub)
		}
		break // one write
	}
	return nil
}

// runsScript asks, of a value kept as markup (f, an element of ours became
// one), whether what runs script is kept too. A field for formatted text
// (a wiki's pages, a comment's HTML) keeps harmless elements by design, and
// a filter takes the rest out. One submission holds an event handler, a
// javascript: link, a data block in a script element, and a frame with a
// document of its own, all of which do nothing. Any kept proves f, which
// then shows it. With the text around them shown, and none of them kept,
// each is sent alone: a filter that takes out all from a "<" to the end of
// a "script" (DVWA's) takes the others with it. With none kept then
// either, it reports false, and notes the field. Where the submission
// wasn't accepted, or isn't shown whole, f stands as it was.
func (st *storedRun) runsScript(ctx context.Context, sd *seed, sk sink, f *finding.Finding) (*finding.Finding, *httpx.Exchange, bool) {
	proven, sub, whole := st.scriptKept(ctx, sd, sk, f, allScriptParts)
	if proven != nil {
		return proven, sub, true
	}
	if !whole {
		return f, nil, true
	}
	for _, part := range allScriptParts {
		if proven, sub, _ := st.scriptKept(ctx, sd, sk, f, []scriptPart{part}); proven != nil {
			return proven, sub, true
		}
	}
	st.env.Note(fmt.Sprintf("%s in %s is shown as HTML at %s, with event handlers, javascript: links, scripts, and frames taken out: "+
		"a filter for formatted text, not reported as stored XSS; check that the filter is up to date", sd.point.Name, sd.sub, sk.URL))
	return nil, nil, false
}

// scriptPart is a kind of markup that runs script.
type scriptPart int

const (
	partHandler scriptPart = iota
	partLink
	partScript
	partFrame
)

var allScriptParts = []scriptPart{partHandler, partLink, partScript, partFrame}

// scriptKept submits parts and returns f proven by the first one kept, with
// the submission. whole says the text around them was shown.
func (st *storedRun) scriptKept(ctx context.Context, sd *seed, sk sink, f *finding.Finding, parts []scriptPart) (proven *finding.Finding, sub *httpx.Exchange, whole bool) {
	start, end := "yw"+inject.Letters(8), "yw"+inject.Letters(8)
	tag, mark := "yw"+inject.Letters(8), "yw"+inject.Letters(8)
	payload := start
	for _, part := range parts {
		switch part {
		case partHandler:
			payload += "<" + tag + ` onclick="0">x</` + tag + ">"
		case partLink:
			payload += `<a href="javascript:` + mark + `">x</a>`
		case partScript:
			payload += `<script type="text/plain">` + mark + `</script>`
		case partFrame:
			payload += `<iframe srcdoc="` + mark + `"></iframe>`
		}
	}
	payload += end
	if sd.sub.Kind == "json" {
		ex, err := st.store.SendJSON(ctx, sd.point, payload)
		if err != nil {
			return nil, nil, false
		}
		sub = ex
	} else if sub, _ = st.store.Submit(ctx, sd.sub, map[string]string{sd.point.Name: payload}); sub == nil {
		return nil, nil, false
	}
	page, err := st.shownAt(ctx, sk, payload)
	if err != nil || page == nil {
		return nil, nil, false
	}
	kept, what := "", ""
	is := func(v string) bool { return strings.Contains(v, mark) }
	if el, ok := elementWith(page.Body, tag, "onclick", func(string) bool { return true }); ok {
		kept, what = el.raw, "an event handler"
	} else if link := markupLink(page.Body, mark); link != "" {
		kept, what = link, "a link to a javascript: URL"
	} else if i := bytes.Index(page.Body, []byte(`<script type="text/plain">`+mark)); i >= 0 && !sk.Rendered { // drawn by a script, it wouldn't run
		kept, what = `<script type="text/plain">`+mark, "a script element"
	} else if el, ok := elementWith(page.Body, "iframe", "srcdoc", is); ok {
		kept, what = el.raw, "a frame with a document of its own"
	}
	if kept == "" {
		return nil, nil, bytes.Contains(page.Body, []byte(start)) && bytes.Contains(page.Body, []byte(end))
	}
	ev := page.Evidence()
	ev.Payload, ev.Highlight, ev.Data = payload, kept, f.Evidence.Data
	ev.Data["why"] = "the stored value is shown as HTML, and " + what + " in it is kept (" + kept + ")"
	f.Evidence = ev
	return f, sub, true
}

// finish completes a finding shown at v (the seed's page, or the page a
// submission made).
func (st *storedRun) finish(ctx context.Context, sd *seed, f *finding.Finding, v storing.View, submitted *httpx.Exchange) *finding.Finding {
	f.RuleID = ruleStored
	f.Evidence.Data["shown_at"] = v.URL
	if v.Rendered {
		f.Evidence.Data["drawn_by"] = "the page's script (the page is shown as the browser drew it)"
	}
	// What the finding rests on: a later submission replaces a field
	// that holds one value (a profile's name), so the seed may be gone.
	proof := f.Evidence.Highlight
	if proof == "" {
		proof = sd.token
	}
	f.Evidence.Data["seen_by"] = st.seenBy(ctx, v, proof)
	if submitted != nil {
		f.Evidence.Related = append(f.Evidence.Related, submitted.Exchange("The submission"))
	}
	return f
}

// markupLink finds a link to a javascript: URL that holds a marker, as
// Markdown and BBCode renderers draw one.
func markupLink(body []byte, marker string) string {
	re := regexp.MustCompile(`(?i)<a\b[^>]*\bhref\s*=\s*["']?\s*javascript:` + regexp.QuoteMeta(marker) + `[^>]*>`)
	return string(re.Find(body))
}

// tryMarkup submits a Markdown link and a BBCode link to javascript:
// URLs (OWASP ASVS V1.3.5): a renderer that allows any scheme draws a link
// that runs script when clicked. The URL names a marker, which does
// nothing when run. It returns the finding and the submission.
func (st *storedRun) tryMarkup(ctx context.Context, sd *seed, sk sink) (*finding.Finding, *httpx.Exchange) {
	m := "yw" + inject.Letters(8)
	payload := "[" + m + "](javascript:" + m + ") [url=javascript:" + m + "]" + m + "[/url]"
	var sub *httpx.Exchange
	if sd.sub.Kind == "json" {
		ex, err := st.store.SendJSON(ctx, sd.point, payload)
		if err != nil {
			return nil, nil
		}
		sub = ex
	} else {
		sub, _ = st.store.Submit(ctx, sd.sub, map[string]string{sd.point.Name: payload})
	}
	page, err := st.shownAt(ctx, sk, payload)
	if err != nil {
		return nil, sub
	}
	link := markupLink(page.Body, m)
	st.env.Log.Debug("stored markup", "field", sd.point.Name, "shown", bytes.Contains(page.Body, []byte(m)), "link", link)
	if link == "" {
		return nil, sub
	}
	ev := page.Evidence()
	ev.Payload = payload
	ev.Highlight = link
	ev.Data = map[string]string{"context": "markup", "technique": "markdown",
		"why": "a Markdown or BBCode link to a javascript: URL was drawn as a link (" + link + "): clicked, it runs script"}
	return &finding.Finding{RuleID: ruleStored, Confidence: finding.ConfidenceCertain, Evidence: ev,
		Location: finding.Location{URL: sd.point.URL.String(), Method: sd.point.Method, Parameter: sd.point.Name,
			ParameterIn: string(sd.point.Location)}}, sub
}

// payloadMarker finds the marker a payload carries.
var payloadMarker = regexp.MustCompile(`yw[a-z0-9]{8}`)

// shownAt fetches the page that shows a payload just submitted: the seed's
// page, or, where each submission makes an object of its own (MantisBT's
// saved filters, each with an edit page), the new page that the seed's
// page's parent now links to.
func (st *storedRun) shownAt(ctx context.Context, sk sink, payload string) (*httpx.Exchange, error) {
	ex, err := sk.Fetch(ctx, st.env)
	marker := payloadMarker.FindString(payload)
	if err != nil || marker == "" || bytes.Contains(ex.Body, []byte(marker)) || sk.parent == "" || sk.Rendered {
		return ex, err
	}
	fetch := func(u string) (*httpx.Exchange, error) {
		return storing.View{URL: u, Viewer: sk.Viewer}.Fetch(ctx, st.env)
	}
	parent, err := fetch(sk.parent)
	if err != nil {
		return ex, nil
	}
	// The new object's page is the sink's kind of page (its path, another
	// id): those first, and the others (a link that switches a view, as
	// MantisBT's set_project.php does) only if none shows the payload.
	var fresh []*url.URL
	for _, u := range storing.NewLinks(st.env, parent, nil) {
		if !sk.parentLinks[storing.WithoutTokens(u)] {
			fresh = append(fresh, u)
		}
	}
	sinkPath := ""
	if su, err := url.Parse(sk.URL); err == nil {
		sinkPath = su.Path
	}
	sort.SliceStable(fresh, func(i, j int) bool { return fresh[i].Path == sinkPath && fresh[j].Path != sinkPath })
	tried := 0
	for _, u := range fresh {
		if tried++; tried > 30 || ctx.Err() != nil {
			break
		}
		if got, err := fetch(u.String()); err == nil && bytes.Contains(got.Body, []byte(marker)) {
			return got, nil
		}
	}
	return ex, nil
}

// evidenceURL is the URL of the page a finding's evidence shows.
func evidenceURL(f *finding.Finding, fallback string) string {
	if f.Evidence.Request != nil && f.Evidence.Request.URL != "" {
		return f.Evidence.Request.URL
	}
	return fallback
}

// maxStoredPlaces bounds the places a seed's payloads are submitted for.
const maxStoredPlaces = 6

// placeRank orders where a stored value is shown by how likely a payload
// works there: what the probe showed first (a context whose key character
// comes back as sent), then the context.
func placeRank(r reflection) int {
	base := map[string]int{ctxHTML: 0, ctxComment: 1, ctxAttr: 2, ctxURLAttr: 3, ctxRaw: 4}[r.kind]
	if r.surv == nil {
		return 10 + base
	}
	key := map[string]string{ctxHTML: "<", ctxComment: ">", ctxAttr: r.quote + " ", ctxURLAttr: ":", ctxRaw: "</"}[r.kind]
	if r.surv.Allows(key) {
		return base
	}
	return 20 + base
}

// seedProof is the seed's own proof, with no further submissions: in page
// text that keeps '<', the probe's '<' and marker became an element.
func seedProof(sd *seed, r reflection, sk sink) *finding.Finding {
	if sd.probe == nil || r.kind != ctxHTML {
		return nil
	}
	tag := sd.probe.Marker('<')
	raw, ok := hasElement(sk.ex.Body, tag)
	if !ok {
		return nil
	}
	ev := sk.ex.Evidence()
	ev.Payload = sd.probe.Payload()
	ev.Highlight = raw
	ev.Data = map[string]string{"context": r.kind, "technique": "seed", "characters": r.surv.Summary(),
		"why": "the stored probe's '<' and the marker after it became an element (" + raw + ") on the page"}
	return &finding.Finding{RuleID: ruleStored, Confidence: finding.ConfidenceCertain, Evidence: ev,
		Location: finding.Location{URL: sd.point.URL.String(), Method: sd.point.Method, Parameter: sd.point.Name,
			ParameterIn: string(sd.point.Location)}}
}

// inferred reports a seed stored in a script where '<' and '/' survive:
// </script> would end it. Sending that would break the page's script for
// its visitors, so the seed is the evidence.
func inferred(sd *seed, r reflection, sk sink) *finding.Finding {
	if r.kind != ctxRaw || r.tag != "script" || r.surv == nil || !r.surv.Known('/') || !r.surv.Allows("</") {
		return nil
	}
	ev := sk.ex.Evidence()
	ev.Payload = sd.probe.Payload()
	ev.Highlight = sd.token
	ev.Data = map[string]string{"context": r.kind, "element": "script", "technique": "inferred",
		"characters": r.surv.Summary(),
		"why": "the stored value is in a script block, where '<' and '/' are kept as sent: </script> would end the " +
			"script and start markup; it isn't sent, as it would break the page's script for its visitors"}
	return &finding.Finding{RuleID: ruleStored, Confidence: finding.ConfidenceFirm, Evidence: ev,
		Location: finding.Location{URL: sd.point.URL.String(), Method: sd.point.Method, Parameter: sd.point.Name,
			ParameterIn: string(sd.point.Location)}}
}

// seenBy says who sees the stored value: anyone (it's on the page fetched
// without the scan's session), signed-in users, or only another of the
// scan's accounts. A page a script draws isn't drawn again for a visitor.
func (st *storedRun) seenBy(ctx context.Context, v storing.View, token string) string {
	if v.Viewer != nil {
		return "the account " + v.Viewer.Name + " (" + v.Viewer.Role + "), where the account that stored it isn't shown it"
	}
	req, err := http.NewRequestWithContext(httpx.Anonymous(ctx), http.MethodGet, v.URL, nil)
	if err == nil {
		if ex, err := st.env.HTTP.Do(req); err == nil && bytes.Contains(ex.Body, []byte(token)) {
			return "anyone"
		}
	}
	if _, signed := engine.Get(st.env.KB, facts.Session); signed || st.env.HTTP.HasSession() || st.env.HTTP.Cookie() != "" {
		return "signed-in users"
	}
	return "this scan's visitor (the page needs its cookies)"
}
