// Package logic tests the rules a site's pages show and its server may
// not keep: limits on quantities, prices, dates, and choices.
package logic

import (
	"context"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/fieldrule"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/storing"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(ClientLimits{}) }

const (
	rulePrice    = "logic.client-only.price"
	ruleNegative = "logic.client-only.negative"
	ruleRange    = "logic.client-only.range"
	ruleChoice   = "logic.client-only.choice"
	ruleReadOnly = "logic.client-only.read-only"
	ruleText     = "logic.client-only.text"
)

// ClientLimits looks for limits only the client has. The page (its HTML,
// or its script: discovery.form-limits), or the API's description, says
// what a field takes. The check sends the form once with values within
// the limits, and finds where the site shows them again; then once for
// each limit worth testing, with a value just past it.
//
// The answer alone proves nothing: a form refused is often a 200, and a
// server may trim or clamp a value. A finding needs the value itself, past
// the limit, stored and shown back.
type ClientLimits struct{}

func (ClientLimits) Meta() engine.Meta {
	return engine.Meta{
		ID:   "logic.client-limits",
		Name: "Limits only the client has",
		Description: "Sends forms, and JSON requests with an API description, with values just past the limits the page or the " +
			"description sets (a range, a price, a choice, a read-only value, a format, a length), and reports those the server " +
			"stored or used, shown by the site afterwards. An edited record is put back; at most " + strconv.Itoa(maxSubmissions) + " submissions in a scan.",
		Phase:         engine.PhaseActive,
		Leads:         true, // before payloads fill the lists it reads, and spend the scan's budget of records
		Intrusiveness: engine.Intrusive,
		Tags:          []string{"logic", "forms", "api"},
		Rules:         []string{rulePrice, ruleNegative, ruleRange, ruleChoice, ruleReadOnly, ruleText},
	}
}

// Bounds on what one scan sends.
const (
	maxSubmissions = 100
	maxPerForm     = 6
)

// Kinds of limit beside fieldrule's.
const (
	kindPrice    = "price"
	kindReadOnly = "read-only value"
)

// limit is one limit of a field, to be stepped past.
type limit struct {
	field string
	fieldrule.Break
	source string // who sets it: "the page's HTML", "the page's script", "the API's description"
	good   string // a value within it
}

func (l limit) rule() string {
	switch l.Kind {
	case kindPrice:
		return rulePrice
	case kindReadOnly:
		return ruleReadOnly
	case fieldrule.Choice:
		return ruleChoice
	case fieldrule.BelowMin, fieldrule.AboveMax:
		if v, err := strconv.ParseFloat(l.Value, 64); err == nil && v < 0 && !strings.HasPrefix(l.Limit, "-") {
			return ruleNegative
		}
		return ruleRange
	}
	return ruleText
}

// worth orders limits: what matters most is tested first.
func (l limit) worth() int {
	return map[string]int{rulePrice: 0, ruleNegative: 1, ruleReadOnly: 2, ruleRange: 3, ruleChoice: 4, ruleText: 5}[l.rule()]
}

const (
	fromHTML   = "the page's HTML"
	fromScript = "the page's script"
	fromAPI    = "the API's description"
)

type run struct {
	env   *engine.Env
	store *storing.Store
	sent  int
	// found is what was proven, by request and rule.
	found map[string]*group
	order []string
}

// group is a finding: a request's limits of one rule that don't hold.
type group struct {
	loc    finding.Location
	rule   string
	fields []string
	limits []string
	proof  *httpx.Exchange
	first  proven
}

// proven is a limit the server doesn't have, and how that shows.
type proven struct {
	limit
	how   string          // "the page lists the record with it"
	where string          // the page's address
	text  string          // what the page shows
	ex    *httpx.Exchange // the submission
	page  *httpx.Exchange // what shows it
}

func (ClientLimits) Run(ctx context.Context, env *engine.Env) error {
	r := &run{env: env, store: storing.New(env), found: map[string]*group{}}
	r.store.KeepCookies = true
	client := engine.Slice(env.KB, facts.ClientForms)
	for _, sub := range storing.Submissions(env, nil) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if sub.Kind == "form" && sub.Method != "GET" && !sub.Points[0].Hazard().Found() {
			r.form(ctx, sub, client)
		}
	}
	r.api(ctx, client)
	r.report()
	if r.sent > 0 {
		r.store.Notes("limits were tested", "yw")
	}
	return ctx.Err()
}

// spend counts a submission toward the scan's bound.
func (r *run) spend() bool {
	if r.sent >= maxSubmissions {
		return false
	}
	r.sent++
	return true
}

var priceName = regexp.MustCompile(`(?i)(?:^|[-_.\[])(?:unit)?(?:price|amount|cost|total|subtotal|fee|rate|discount)(?:$|[-_.\]])|(?:Price|Amount|Cost|Total|Fee|Discount)$`)

// text makes a value for a text field that nothing else on the site has,
// that the field takes; "" when it can't hold one.
func text(rule fieldrule.Rule) string {
	for _, n := range []int{12, 8, 6} {
		v := "yw" + strings.ToLower(inject.Letters(n))
		if rule.Valid(v) {
			return v
		}
		if rule.MinLen > 0 && rule.Pattern == "" {
			if v = v + strings.Repeat("a", max(0, rule.MinLen-len(v))); rule.Valid(v) {
				return v
			}
		}
	}
	return ""
}

// middle is a number the field takes that pages seldom show by chance.
func middle(rule fieldrule.Rule) string {
	for _, v := range []string{"37", "23", "17", "7", "3"} {
		if rule.Valid(v) {
			return v
		}
	}
	if rule.Min != nil {
		step := rule.Step
		if step == 0 {
			step = 1
		}
		if v := strconv.FormatFloat(*rule.Min+3*step, 'f', -1, 64); rule.Valid(v) {
			return v
		}
	}
	return rule.Fit("1")
}

// limitsOf lists a field's limits, and the value to send in it when
// another is tested ("" to leave it as the form has it).
func limitsOf(f htmlx.Field, edit bool) (out []limit, good string) {
	add := func(b fieldrule.Break, good string) {
		out = append(out, limit{field: f.Name, Break: b, source: fromHTML, good: good})
	}
	if n, err := strconv.ParseFloat(f.Value, 64); err == nil && n > 0 && priceName.MatchString(f.Name) && (f.Type == "hidden" || f.ReadOnly) {
		// A price the page sends back: a little less.
		lower := n - 1
		if lower <= 0 {
			lower = n / 2
		}
		add(fieldrule.Break{Kind: kindPrice, Limit: f.Value, Value: strconv.FormatFloat(lower, 'f', -1, 64)}, f.Value)
		return out, ""
	}
	if f.Type == "hidden" || f.Type == "submit" || storing.IDField.MatchString(f.Name) {
		return nil, ""
	}
	if f.ReadOnly {
		if edit && storing.TextTypes[f.Type] && f.Value != "" {
			add(fieldrule.Break{Kind: kindReadOnly, Limit: f.Value, Value: f.Value + " yw" + strings.ToLower(inject.Letters(6))}, f.Value)
		}
		return out, ""
	}
	switch {
	case f.Type == "select":
		if len(f.Rule.Options) == 0 {
			return nil, ""
		}
		good = f.Rule.Fit(f.Value)
	case f.Type == "number" || f.Type == "range" || f.Rule.Type == "number":
		good = middle(f.Rule)
	case storing.TextTypes[f.Type] && f.Rule.Type == "":
		if good = text(f.Rule); good == "" {
			good = f.Rule.Fit(inject.PlausibleValue(f))
		}
	default:
		good = f.Rule.Fit(inject.PlausibleValue(f))
		if v := text(fieldrule.Rule{}) + "@example.com"; f.Rule.Type == "email" && f.Rule.Valid(v) {
			good = v
		}
	}
	if edit && f.Value != "" {
		good = f.Value
	}
	for _, b := range f.Rule.Breaks(good) {
		if b.Kind == fieldrule.Choice {
			if _, err := strconv.ParseFloat(b.Value, 64); err != nil {
				b.Value = "yw" + strings.ToLower(inject.Letters(8))
			}
		}
		add(b, good)
	}
	return out, good
}

// form tests one form.
func (r *run) form(ctx context.Context, sub *storing.Submission, client []facts.ClientForm) {
	if r.sent+2 > maxSubmissions {
		return
	}
	seenNames := map[string]bool{}
	for _, p := range sub.Points {
		seenNames[p.Name] = true
	}
	cf := clientForm(client, sub, seenNames)
	if cf == nil && !anyLimit(sub.Points) && !r.hasPrice(sub) {
		return // nothing says it has a limit
	}
	fields, ok := r.store.Prepare(ctx, sub)
	if !ok {
		return
	}
	ctx = httpx.WithFormIntent(ctx, string(sub.Points[0].Intent))
	edit := sub.Points[0].Restore != nil
	var limits []limit
	good := map[string]string{}
	names := make([]string, 0, len(fields))
	for n := range fields {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		f := fields[n]
		if edit && storing.Leave(inject.Point{Name: n}, fields) {
			continue
		}
		ls, g := limitsOf(f, edit)
		limits = append(limits, ls...)
		if g != "" && !edit && f.Type != "checkbox" && f.Type != "radio" {
			good[n] = g
		}
	}
	if cf != nil {
		limits = append(limits, scriptLimits(cf, fields, good, edit)...)
	}
	if len(limits) == 0 {
		return
	}
	limits = pick(limits)
	r.env.Log.Debug("client limits", "form", sub.String(), "edit", edit, "limits", len(limits))
	var got []proven
	if edit {
		got = r.edit(ctx, sub, fields, limits)
	} else {
		got = r.create(ctx, sub, limits, good)
	}
	for _, p := range got {
		r.add(finding.Location{URL: sub.Action.String(), Method: sub.Method, Parameter: p.field, ParameterIn: string(sub.Points[0].Location)}, p)
	}
}

// hasPrice reports a form as crawled holding a price it sends back.
func (r *run) hasPrice(sub *storing.Submission) bool {
	for _, p := range sub.Points {
		if priceName.MatchString(p.Name) {
			return true
		}
	}
	return false
}

func anyLimit(pts []inject.Point) bool {
	for _, p := range pts {
		if p.Rule.Limits() {
			return true
		}
	}
	return false
}

// pick keeps the limits worth most, up to maxPerForm, with no more than
// two of a text's format and length.
func pick(ls []limit) []limit {
	sort.SliceStable(ls, func(i, j int) bool { return ls[i].worth() < ls[j].worth() })
	var out []limit
	texts := 0
	seen := map[string]bool{}
	for _, l := range ls {
		if l.rule() == ruleText {
			if texts++; texts > 2 {
				continue
			}
		}
		if k := l.field + "|" + l.Kind; !seen[k] && len(out) < maxPerForm {
			seen[k] = true
			out = append(out, l)
		}
	}
	return out
}

// clientForm finds what the browser learned of the form.
func clientForm(client []facts.ClientForm, sub *storing.Submission, names map[string]bool) *facts.ClientForm {
	for i, c := range client {
		if c.Form.Action == nil || len(c.Points) > 0 || c.Form.Action.Path != sub.Action.Path || !strings.EqualFold(c.Form.Method, sub.Method) {
			continue
		}
		all := true
		for n := range c.Values {
			all = all && (names[n] || strings.HasPrefix(n, "#") || strings.HasPrefix(n, "@"))
		}
		if all {
			return &client[i]
		}
	}
	return nil
}

// scriptLimits are the limits only the form's script has. good takes the
// values it accepts, where this package's own would be refused.
func scriptLimits(cf *facts.ClientForm, fields map[string]htmlx.Field, good map[string]string, edit bool) []limit {
	changed := map[string]bool{}
	for _, k := range cf.Changed {
		changed[k] = true
	}
	limited := map[string]bool{}
	for _, l := range cf.Limits {
		limited[l.Field] = true
	}
	for k, v := range cf.Values {
		if _, ok := good[k]; ok && !edit && (changed[k] || limited[k]) {
			good[k] = v
		}
	}
	var out []limit
	for _, l := range cf.Limits {
		f, ok := fields[l.Field]
		if !ok || edit && storing.Leave(inject.Point{Name: l.Field}, fields) {
			continue
		}
		g := cf.Values[l.Field]
		b := l.Break
		switch {
		case edit && f.Value != "":
			g = f.Value
		case edit:
		case (b.Kind == fieldrule.Format || b.Kind == fieldrule.TooLong) && !changed[l.Field]:
			// A value of its own, to tell the record by.
			if g = text(f.Rule); g == "" || utf8.RuneCountInString(g) > utf8.RuneCountInString(b.Value) {
				g = cf.Values[l.Field]
				break
			}
			good[l.Field] = g
			if b.Kind == fieldrule.Format {
				b.Value = g + "~"
			} else {
				b.Value = g + strings.Repeat("x", utf8.RuneCountInString(b.Value)-utf8.RuneCountInString(g))
			}
		case b.Kind == fieldrule.BelowMin || b.Kind == fieldrule.AboveMax:
			if v := between(cf.Limits, l.Field, f.Rule); v != "" {
				g = v
				good[l.Field] = v
			}
		}
		out = append(out, limit{field: l.Field, Break: b, source: fromScript, good: g})
	}
	return out
}

// between is a number within the limits a script sets on a field.
func between(ls []facts.ClientLimit, field string, rule fieldrule.Rule) string {
	rule.Type = "number"
	for _, l := range ls {
		if l.Field != field {
			continue
		}
		n, err := strconv.ParseFloat(l.Limit, 64)
		if err != nil {
			continue
		}
		switch l.Kind {
		case fieldrule.BelowMin:
			rule.Min = &n
		case fieldrule.AboveMax:
			rule.Max = &n
		}
	}
	if v := middle(rule); rule.Valid(v) {
		return v
	}
	return ""
}

func (r *run) add(loc finding.Location, p proven) {
	k := loc.Method + " " + loc.URL + " " + p.rule()
	g := r.found[k]
	if g == nil {
		g = &group{loc: loc, rule: p.rule(), first: p, proof: p.ex}
		r.found[k] = g
		r.order = append(r.order, k)
	}
	g.fields = append(g.fields, p.field)
	g.limits = append(g.limits, p.field+": "+p.Kind+" "+cut(p.Limit)+" ("+p.source+"), took "+cut(p.Value))
}

func cut(s string) string {
	if rs := []rune(s); len(rs) > 60 {
		return string(rs[:40]) + "... (" + strconv.Itoa(len(rs)) + " characters)"
	}
	return s
}

func (r *run) report() {
	for _, k := range r.order {
		g := r.found[k]
		if g.proof == nil {
			continue
		}
		ev := g.proof.Evidence()
		ev.Payload = g.first.field + "=" + cut(g.first.Value)
		ev.Highlight = g.first.text
		ev.Data = map[string]string{"limits": strings.Join(g.limits, "; "), "shown": g.first.how, "shown_at": g.first.where}
		if g.first.page != nil && g.first.page != g.proof {
			shown := g.first.page.Evidence()
			ev.Related = append(ev.Related, finding.Exchange{Label: "The page showing it", Request: shown.Request, Response: shown.Response})
		}
		r.env.Emit(finding.Finding{RuleID: g.rule, Confidence: finding.ConfidenceFirm, Location: g.loc, Evidence: ev})
	}
}
