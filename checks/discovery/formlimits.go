package discovery

import (
	"bytes"
	"context"
	"maps"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/fieldrule"
	"github.com/adcaudill/yawast2/internal/formintent"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/storing"
)

func init() { engine.Register(FormLimits{}) }

// FormLimits learns what the site's forms take from the pages themselves.
// A page's script can check more than its HTML says (a range, a format, a
// length), and reading that out of minified code is guesswork; the browser
// runs it instead. Each form is filled in and submitted with every request
// but GETs held in the browser, so the only requests the site sees are the
// page's own. It finds
//
//   - values the page sends the form with, where the checks' usual ones
//     are refused: the injection checks then use them, rather than have
//     each payload stopped by another field's check;
//   - the limits only the script has, by trying values around them, for
//     logic.client-limits to test the server with.
type FormLimits struct{}

func (FormLimits) Meta() engine.Meta {
	return engine.Meta{
		ID:   "discovery.form-limits",
		Name: "Form limits",
		Description: "Fills in the site's forms in a headless browser, with every request but GETs held there, to learn what the " +
			"pages' scripts accept: values that pass, which the injection checks then use, and the limits only the script has.",
		Phase:         engine.PhaseAnalysis,
		After:         []string{"discovery.render"},
		Intrusiveness: engine.Intrusive,
		Tags:          []string{"discovery", "browser"},
	}
}

// Bounds on the time spent in the browser.
const (
	maxLimitForms = 40
	maxSameShape  = 3 // forms alike but for the record they're for
	maxFormTries  = 120
	maxFormLoads  = 10
	limitTabs     = 3
)

var (
	maxFormTime = 40 * time.Second        // on one form
	refuseWait  = 150 * time.Millisecond  // for a page that marks what it refuses
	verifyWait  = 1200 * time.Millisecond // for each limit found, once more
	confirmWait = 2500 * time.Millisecond // before a refusal the page doesn't mark counts
)

type limitForm struct {
	page  *url.URL
	form  htmlx.Form
	index int
}

func (FormLimits) Run(ctx context.Context, env *engine.Env) error {
	pages := formPages(env)
	if len(pages) == 0 || env.Settings.Render == "never" {
		return nil
	}
	pool, done := env.Browser()
	defer done()
	if !pool.Available() {
		env.Note("limits that only the forms' scripts have weren't looked for: install Chrome or Chromium, or set --browser")
		return nil
	}
	queue := make(chan *url.URL, len(pages))
	for _, p := range pages {
		queue <- p
	}
	close(queue)
	taken := newFormSet()
	worker := func() {
		tab, err := pool.NewTab(ctx, nil)
		if err != nil {
			env.Log.Debug("form limits: no tab", "err", err)
			return
		}
		defer tab.Close()
		site := registrable(env.Target.Hostname())
		tab.SetScope(func(host string) bool { return registrable(host) == site })
		for page := range queue {
			if ctx.Err() != nil {
				return
			}
			for _, lf := range formsOn(ctx, env, tab, page) {
				if !taken.take(lf) {
					continue
				}
				if cf, ok := tryForm(ctx, env, tab, lf); ok {
					engine.Append(env.KB, facts.ClientForms, cf)
				}
			}
		}
	}
	parts := make([]func(), min(limitTabs, len(pages)))
	for i := range parts {
		parts[i] = worker
	}
	env.Together(ctx, parts...)
	return ctx.Err()
}

// formPages are the pages holding a form to try, one for each form: a
// form on every page is tried on the first.
func formPages(env *engine.Env) []*url.URL {
	var out []*url.URL
	seen, pages := map[string]bool{}, map[string]bool{}
	for _, f := range engine.Slice(env.KB, facts.Forms) {
		if !limitCandidate(env, f.Page, f.Form) {
			continue
		}
		k := clientFormKey(f.Page, f.Form, 0)
		if seen[k] {
			continue
		}
		seen[k] = true
		if u := f.Page.String(); !pages[u] && len(out) < maxLimitForms {
			pages[u] = true
			out = append(out, f.Page)
		}
	}
	return out
}

// limitCandidate reports whether a form may be tried: one that sends
// something to the site, with a field to fill in, that the safety filter
// lets through, and that isn't for signing in or registering.
func limitCandidate(env *engine.Env, page *url.URL, f htmlx.Form) bool {
	if page == nil || !sameOrigin(env.Target, page) || (f.Action != nil && !sameOrigin(env.Target, f.Action)) {
		return false
	}
	if f.Method == http.MethodGet && (f.MethodSet || f.ActionSet) {
		return false // a search: a page load, which isn't held
	}
	// (A form without a method reads as a search; what a script sends for
	// it is only known by trying.)
	if storing.LeavesForm(page, f) || (f.Method != http.MethodGet && formintent.Classify(f.Action, f) == formintent.Search) ||
		(!env.Settings.Destructive && inject.PageFormHazard(page, f).Found()) {
		return false
	}
	for _, fl := range f.Fields {
		if storing.TextTypes[fl.Type] || limitTypes[fl.Type] {
			return true
		}
	}
	return len(f.Fields) == 0 // a script's form may name no field
}

var limitTypes = map[string]bool{"number": true, "range": true, "email": true, "tel": true, "url": true, "date": true,
	"datetime-local": true, "time": true, "month": true}

func clientFormKey(page *url.URL, f htmlx.Form, index int) string {
	var names []string
	for _, fl := range f.Fields {
		names = append(names, fl.Name)
	}
	sort.Strings(names)
	k := f.Method + " "
	if f.Action != nil && f.ActionSet {
		k += f.Action.Path
	} else {
		k += page.Path + "#" + page.Fragment
	}
	if len(names) == 0 {
		k += " " + page.String() + " " + strconv.Itoa(index)
	}
	return k + " " + strings.Join(names, ",")
}

// formSet is the forms tried, over all the tabs.
type formSet struct{ ch chan map[string]int }

func newFormSet() formSet {
	s := formSet{make(chan map[string]int, 1)}
	s.ch <- map[string]int{}
	return s
}

func (s formSet) take(lf limitForm) bool {
	m := <-s.ch
	defer func() { s.ch <- m }()
	k := clientFormKey(lf.page, lf.form, lf.index)
	if m[k] > 0 || m[""] >= maxLimitForms {
		return false
	}
	shape := "shape " + formShape(lf)
	if m[shape] >= maxSameShape {
		return false
	}
	m[k]++
	m[shape]++
	m[""]++
	return true
}

var digits = regexp.MustCompile(`\d+`)

// formShape is the same for the forms of records alike: the product pages
// of a shop (product_12_qty, product_13_qty), or each record's edit page.
func formShape(lf limitForm) string {
	k := clientFormKey(lf.page, lf.form, lf.index)
	for _, fl := range lf.form.Fields {
		if !digits.MatchString(fl.Name) {
			continue
		}
		var names []string
		for _, fl := range lf.form.Fields {
			names = append(names, digits.ReplaceAllString(fl.Name, "#"))
		}
		sort.Strings(names)
		return strings.Join(names, ",")
	}
	return digits.ReplaceAllString(k, "#")
}

func load(ctx context.Context, tab *browser.Tab, page *url.URL) (string, bool) {
	if page.Fragment != "" {
		_ = tab.Navigate(ctx, "about:blank")
	}
	if err := tab.Navigate(ctx, page.String()); err != nil {
		return "", false
	}
	html, _, err := tab.Snapshot()
	return html, err == nil
}

func formsOn(ctx context.Context, env *engine.Env, tab *browser.Tab, page *url.URL) []limitForm {
	html, ok := load(ctx, tab, page)
	if !ok {
		return nil
	}
	_, forms := htmlx.Parse(page, []byte(html))
	var out []limitForm
	for i, f := range forms {
		if limitCandidate(env, page, f) {
			out = append(out, limitForm{page: page, form: f, index: i})
		}
	}
	return out
}

// formTry tries one form.
type formTry struct {
	ctx    context.Context
	tab    *browser.Tab
	ft     *browser.FormTester
	lf     limitForm
	fields map[string]browser.FormField
	values map[string]string // the page sends the form with these
	target string            // where it sends them: method and path
	// The page sends the form once, then needs loading again; loads counts
	// those.
	once, used bool
	loads      int
	tries      int
	until      time.Time
}

func tryForm(ctx context.Context, env *engine.Env, tab *browser.Tab, lf limitForm) (facts.ClientForm, bool) {
	cf := facts.ClientForm{Page: lf.page, Form: lf.form}
	ft, err := tab.NewFormTester(lf.index)
	if err != nil {
		return cf, false
	}
	defer ft.Close()
	t := &formTry{ctx: ctx, tab: tab, ft: ft, lf: lf, values: map[string]string{}, until: time.Now().Add(maxFormTime)}
	if !t.reload() {
		return cf, false
	}
	rules := map[string]fieldrule.Rule{}
	for _, fl := range lf.form.Fields {
		if _, ok := rules[fl.Name]; !ok {
			rules[fl.Name] = fl.Rule
		}
	}
	usual := t.usual(rules)
	sent, changed := t.accept(usual, rules)
	if sent == nil {
		env.Log.Debug("form limits: the page never sent the form", "page", lf.page.String(), "form", lf.index, "tries", t.tries)
		return cf, false
	}
	cf.Values = maps.Clone(t.values)
	for _, k := range changed {
		if t.fields[k].Name != "" {
			cf.Changed = append(cf.Changed, k)
		}
	}
	cf.Points = scriptPoints(env, lf, *sent, t.values, t.fields, rules)
	t.once = t.try(t.values, confirmWait) == nil
	cf.Limits = t.limits(rules, changed)
	env.Log.Debug("form limits", "page", lf.page.String(), "form", lf.index, "tries", t.tries, "changed", cf.Changed, "limits", len(cf.Limits),
		"script points", len(cf.Points))
	if len(cf.Points) > 0 {
		engine.Append(env.KB, facts.Points, unhazardous(env, cf.Points)...)
	}
	return cf, true
}

func unhazardous(env *engine.Env, pts []inject.Point) []inject.Point {
	return slices.DeleteFunc(slices.Clone(pts), func(p inject.Point) bool {
		return !env.Settings.Destructive && p.Hazard().Found()
	})
}

// reload loads the page again, as it was.
func (t *formTry) reload() bool {
	if _, ok := load(t.ctx, t.tab, t.lf.page); !ok {
		return false
	}
	fields, err := t.ft.Fields()
	if err != nil {
		return false
	}
	t.fields = map[string]browser.FormField{}
	for _, f := range fields {
		t.fields[f.Key] = f
	}
	return len(t.fields) > 0
}

// usual are the values the checks fill the form in with.
func (t *formTry) usual(rules map[string]fieldrule.Rule) map[string]string {
	out := map[string]string{}
	for k, f := range t.fields {
		if !f.Editable {
			continue
		}
		switch f.Type {
		case "checkbox":
			if f.Required {
				out[k] = "on"
			}
		case "radio":
			out[k] = f.Value
		case "select-one":
			if r := rules[k]; f.Value == "" {
				out[k] = r.Fit("")
			}
		case "select-multiple", "password":
		default:
			if f.Value == "" {
				typ := f.Type
				if typ == "textarea" {
					typ = ""
				}
				out[k] = rules[k].Fit(inject.PlausibleFor(f.Name, typ, "yawast"))
			} else {
				out[k] = f.Value
			}
		}
	}
	return out
}

func (t *formTry) spent() bool {
	return t.ctx.Err() != nil || t.tries >= maxFormTries || time.Now().After(t.until)
}

func (t *formTry) try(values map[string]string, patience time.Duration) *browser.Outbound {
	if t.once && t.used {
		if t.loads++; t.loads > maxFormLoads || !t.reload() {
			t.until = time.Time{} // no more of this form
			return nil
		}
		t.used = false
	}
	t.tries++
	sent, err := t.ft.Try(t.ctx, values, patience)
	if err != nil {
		return nil
	}
	o := t.pick(sent, values)
	t.used = t.used || o != nil
	return o
}

// pick is the request that sends the form, of those held: the one to the
// site that carries the most of its values.
func (t *formTry) pick(sent []browser.Outbound, values map[string]string) *browser.Outbound {
	best, most := -1, 0
	if t.target != "" {
		most = -1 // sent where the form is sent: enough by itself
	}
	for i, o := range sent {
		u, err := url.Parse(o.URL)
		if err != nil || !strings.EqualFold(u.Hostname(), t.lf.page.Hostname()) || (t.target != "" && t.target != o.Method+" "+u.Path) {
			continue
		}
		// Decoded: browsers escape characters url.QueryEscape doesn't (~).
		body, err := url.QueryUnescape(string(o.Body))
		if err != nil {
			body = string(o.Body)
		}
		n := 0
		for _, v := range values {
			if len(v) > 0 && (bytes.Contains(o.Body, []byte(v)) || strings.Contains(body, v)) {
				n++
			}
		}
		if n > most {
			best, most = i, n
		}
	}
	if best < 0 {
		return nil
	}
	return &sent[best]
}

// alternatives are values tried in a field that refuses the usual one:
// the field's own example first.
func alternatives(f browser.FormField) []string {
	out := []string{f.Placeholder, "Yawast", "Yawast Test", "yawast1", "12", "25", "100", "2027", "12345", "123456789", "yawast@example.com", "5555550100",
		"(555) 555-0100", "+15555550100", "2027-01-15", "01/15/2027", "15/01/2027", "10:00", "AB1234", "ABC-1234", "AB", "yawast.example.com",
		"https://example.com/", "A longer text, written by the yawast scanner to fill in a field that needs one.", "Yawast-Test-12345", "4111111111111111"}
	return slices.DeleteFunc(out, func(s string) bool { return s == "" })
}

// accept finds values the page sends the form with, starting with the
// usual ones, and returns the request and the fields it had to change.
func (t *formTry) accept(values map[string]string, rules map[string]fieldrule.Rule) (*browser.Outbound, []string) {
	usual := maps.Clone(values)
	next := map[string]int{}
	for !t.spent() {
		o := t.try(values, refuseWait)
		if o == nil && len(t.ft.Flagged()) == 0 {
			o = t.try(values, confirmWait) // slow, or refused without a mark
		}
		if o != nil {
			u, _ := url.Parse(o.URL)
			t.target = o.Method + " " + u.Path
			t.values = values
			var changed []string
			for k, v := range values {
				if usual[k] != v {
					changed = append(changed, k)
				}
			}
			sort.Strings(changed)
			return o, changed
		}
		moved := false
		for _, k := range t.ft.Flagged() {
			f := t.fields[k]
			if !f.Editable || f.Type == "checkbox" || f.Type == "radio" {
				if f.Type == "checkbox" && values[k] == "" {
					values[k], moved = "on", true
				}
				continue
			}
			if f.Tag == "select" {
				continue
			}
			alts := alternatives(f)
			for next[k] < len(alts) {
				v := alts[next[k]]
				next[k]++
				if rules[k].Valid(v) && v != values[k] {
					values[k], moved = v, true
					break
				}
			}
		}
		if !moved {
			return nil, nil // nothing left to change, or nothing says what's wrong
		}
	}
	return nil, nil
}

// passes reports whether the page sends the form with v in field k (the
// other fields at values it takes).
func (t *formTry) passes(k, v string) bool {
	values := maps.Clone(t.values)
	values[k] = v
	if t.try(values, refuseWait) != nil {
		return true
	}
	if slices.Contains(t.ft.Flagged(), k) {
		return false
	}
	if t.spent() {
		return true // out of loads: nothing learned
	}
	return t.try(values, confirmWait) != nil || t.spent()
}

// ready reports whether the page still sends the form with values it
// takes, so that a refusal was about the value.
func (t *formTry) ready() bool { return !t.spent() && t.try(t.values, confirmWait) != nil }

var numeric = regexp.MustCompile(`^-?\d+(?:\.\d+)?$`)

const (
	farNumber = 1000000
	farLength = 300
)

// limits finds what the page refuses in each field that its HTML doesn't
// limit.
func (t *formTry) limits(rules map[string]fieldrule.Rule, changed []string) []facts.ClientLimit {
	var out []facts.ClientLimit
	names := make([]string, 0, len(t.values))
	for k := range t.values {
		names = append(names, k)
	}
	sort.Strings(names)
	add := func(k, kind, limit, value string) {
		// A page slow to send isn't one that refuses.
		values := maps.Clone(t.values)
		values[k] = value
		if t.spent() || t.try(values, verifyWait) != nil || t.spent() {
			return
		}
		out = append(out, facts.ClientLimit{Field: k, Break: fieldrule.Break{Kind: kind, Limit: limit, Value: value}})
	}
	// refused tries v, and makes sure the page is still working after it.
	refused := func(k, v string) bool { return !t.spent() && !t.passes(k, v) && t.ready() }
	for _, k := range names {
		f, r, good := t.fields[k], rules[k], t.values[k]
		if t.spent() || !f.Editable || f.Tag == "select" || f.Type == "checkbox" || f.Type == "radio" || good == "" ||
			storing.IDField.MatchString(k) {
			continue
		}
		if n, err := strconv.ParseFloat(good, 64); err == nil && numeric.MatchString(good) && (f.Type == "number" || f.Type == "range" || inject.NumericName(strings.TrimPrefix(k, "#")) ||
			slices.Contains(changed, k)) {
			g := int(math.Trunc(n))
			if float64(g) != n {
				continue
			}
			if r.Min == nil && g > -1 && refused(k, "-1") {
				bad := t.edge(k, -1, g)
				from := strconv.Itoa(bad + 1)
				if bad == 0 {
					bad = -1 // a zero may mean "none"; this never means anything
				}
				add(k, fieldrule.BelowMin, from, strconv.Itoa(bad))
			}
			if r.Max == nil && g < farNumber && refused(k, strconv.Itoa(farNumber)) {
				bad := t.edge(k, farNumber, g)
				add(k, fieldrule.AboveMax, strconv.Itoa(bad-1), strconv.Itoa(bad))
			}
			continue
		}
		if f.Type != "text" && f.Type != "textarea" && f.Type != "search" {
			continue
		}
		if r.Pattern == "" && refused(k, good+"~") {
			add(k, fieldrule.Format, "the page's script", good+"~")
			continue // what it refuses is the text, not its length
		}
		if n := utf8.RuneCountInString(good); r.MaxLen == 0 && n < farLength && refused(k, good+strings.Repeat("x", farLength-n)) {
			long := func(i int) string { return good + strings.Repeat("x", i-n) }
			lo, hi := n, farLength
			for hi-lo > 1 && !t.spent() {
				if mid := (lo + hi) / 2; t.passes(k, long(mid)) {
					lo = mid
				} else {
					hi = mid
				}
			}
			add(k, fieldrule.TooLong, strconv.Itoa(hi-1), long(hi))
		}
	}
	return out
}

// edge is the number nearest good the page refuses, between bad, which it
// refuses, and good, which it takes.
func (t *formTry) edge(k string, bad, good int) int {
	// Limits are mostly near what's usual: outward from there first.
	for step := 8; bad-good > 2*step && !t.spent(); step *= 4 {
		if !t.passes(k, strconv.Itoa(good+step)) {
			bad = good + step
			break
		}
		good += step
	}
	for abs(good-bad) > 1 && !t.spent() {
		mid := bad + (good-bad)/2
		if t.passes(k, strconv.Itoa(mid)) {
			good = mid
		} else {
			bad = mid
		}
	}
	return bad
}

func abs(n int) int { return max(n, -n) }

// scriptPoints are the parameters of the request a script sends in place
// of the form, each with the rule of the field it carries; none when the
// form is sent as it is.
func scriptPoints(env *engine.Env, lf limitForm, o browser.Outbound, values map[string]string, fields map[string]browser.FormField,
	rules map[string]fieldrule.Rule) []inject.Point {
	u, err := url.Parse(o.URL)
	if err != nil || !sameOrigin(env.Target, u) {
		return nil
	}
	ct := ""
	for k, v := range o.Headers {
		if strings.EqualFold(k, "Content-Type") {
			ct = v
		}
	}
	if lf.form.Action != nil && lf.form.MethodSet && u.Path == lf.form.Action.Path && strings.EqualFold(o.Method, lf.form.Method) && !strings.Contains(ct, "json") {
		return nil
	}
	pts := inject.FromRequest(o.Method, u, ct, string(o.Body), o.Headers, "api@"+lf.page.String())
	for i := range pts {
		pts[i].Context = lf.form.Labels
		if k := fieldOf(pts[i], values, fields); k != "" {
			pts[i].Rule, pts[i].Field = rules[k], k
		}
	}
	return pts
}

// fieldOf is the form's field a parameter carries: the one of its name,
// or the only one with its value.
func fieldOf(p inject.Point, values map[string]string, fields map[string]browser.FormField) string {
	last := p.Name[strings.LastIndexAny(p.Name, ".")+1:]
	plain := strings.NewReplacer("_", "", "-", "")
	for k, f := range fields {
		if last != "" && (strings.EqualFold(plain.Replace(f.Name), plain.Replace(last)) || strings.EqualFold(plain.Replace(k), "#"+plain.Replace(last))) {
			return k
		}
	}
	found := ""
	for k, v := range values {
		if v == p.Value && v != "" {
			if found != "" {
				return ""
			}
			found = k
		}
	}
	return found
}
