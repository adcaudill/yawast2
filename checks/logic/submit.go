package logic

import (
	"context"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/storing"
)

// A sending is one submission, and where to look for what it stored.
type sending struct {
	values map[string]string
	mark   string // text only its record has ("" when the form takes none)
	ex     *httpx.Exchange
	pages  []*page // fetched after it
	answer *page   // the answer itself, when it's a page and not a redirect
}

// mint gives a submission text of its own, so its record can be told from
// the others', keeping each text's length.
func mint(good map[string]string) (values map[string]string, renamed map[string]string, mark string) {
	values, renamed = map[string]string{}, map[string]string{}
	names := make([]string, 0, len(good))
	for n := range good {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		v := good[n]
		if m := marker.FindString(v); m != "" {
			fresh := "yw" + strings.ToLower(inject.Letters(len(m)-2))
			v = strings.Replace(v, m, fresh, 1)
			renamed[m] = fresh
			if len(fresh) > len(mark) {
				mark = fresh
			}
		}
		values[n] = v
	}
	return values, renamed, mark
}

func (r *run) get(ctx context.Context, u string) *page {
	ex, err := r.store.Get(ctx, u)
	if err != nil || ex.Response.StatusCode >= 400 || !storing.IsHTML(ex) {
		return nil
	}
	return read(ex)
}

// send submits the form, and fetches the pages at known, where records
// were seen before, and the one the site led to.
func (r *run) send(ctx context.Context, sub *storing.Submission, values map[string]string, mark string, known []string) *sending {
	if !r.spend() {
		return nil
	}
	ex, after := r.store.SubmitAsShown(ctx, sub, values)
	if ex == nil || ex.Response.StatusCode >= 400 {
		return nil
	}
	s := &sending{values: values, mark: mark, ex: ex}
	if ex.Response.StatusCode < 300 && storing.IsHTML(ex) {
		s.answer = read(ex)
	}
	seen := map[string]bool{}
	look := func(u string) *page {
		if seen[u] {
			return nil
		}
		seen[u] = true
		p := r.get(ctx, u)
		if p != nil {
			s.pages = append(s.pages, p)
		}
		return p
	}
	// Fetched again: a page right after a submission may show what was
	// typed once more, with what's wrong with it.
	if after != nil {
		look(after.Request.URL.String())
	}
	for _, u := range known {
		look(u)
	}
	r.follow(s, look)
	return s
}

// follow fetches the record's own pages: its links, where a list names it.
func (r *run) follow(s *sending, look func(string) *page) {
	if s.mark == "" {
		return
	}
	n := 0
	for i := 0; i < len(s.pages) && i < 4; i++ {
		at, _ := s.pages[i].record(s.mark)
		for _, u := range links(s.pages[i].ex.Request.URL, at) {
			if n < 2 && look(u.String()) != nil {
				n++
			}
		}
	}
}

// shown reports where a submission's record has v in the field, and what
// the page says there.
func (s *sending) shown(field, v string) (how, text string, p *page) {
	own := marker.FindString(v) // a value nothing else on the site has
	for _, p := range s.pages {
		if own != "" {
			for _, l := range p.lines {
				if strings.Contains(l, squash(v)) {
					return "a page fetched afterwards shows it", squash(v), p
				}
			}
			if anySame(p.inputs[field], v) {
				return "the record's form, fetched afterwards, holds it", v, p
			}
			continue
		}
		if s.mark == "" || !p.has(s.mark) {
			continue
		}
		if _, ls := p.record(s.mark); ls != nil {
			if l, ok := shows(ls, v); ok {
				return "the record, on a page fetched afterwards, shows it", l, p
			}
		}
		if p.holds(s.mark) && anySame(p.inputs[field], v) {
			return "the record's form, fetched afterwards, holds it", v, p
		}
	}
	return "", "", nil
}

// create tests a form that makes a record each time.
func (r *run) create(ctx context.Context, sub *storing.Submission, limits []limit, good map[string]string) []proven {
	values, _, mark := mint(good)
	control := r.send(ctx, sub, values, mark, nil)
	if control == nil {
		r.env.Log.Debug("client limits: the form was refused with values within its limits", "form", sub.String())
		return nil
	}
	var known []string
	find := func() bool {
		for _, p := range control.pages {
			if mark != "" && p.has(mark) {
				known = append(known, p.ex.Request.URL.String())
			}
		}
		return len(known) > 0
	}
	if mark != "" && !find() {
		// The record isn't where the site led to: the pages that may list it.
		look, stop := context.WithCancel(ctx)
		pages := append(storing.PagesFor(storing.KnownMap(r.env).PlacesOf(sub), nil), sub.Page)
		storing.Revisit(look, r.env, nil, storing.RevisitOptions{MaxKnown: 10, MaxNew: 4, Pages: pages}, func(v storing.Visit) {
			if p := read(v.Ex); p != nil && v.Ex.Response.StatusCode < 400 && p.has(mark) {
				control.pages = append(control.pages, p)
				stop()
			}
		})
		stop()
		r.follow(control, func(u string) *page {
			p := r.get(ctx, u)
			if p != nil {
				control.pages = append(control.pages, p)
			}
			return p
		})
		find()
	}
	if len(known) > 3 {
		known = known[:3]
	}
	var out []proven
	prev := control
	for _, l := range limits {
		if ctx.Err() != nil {
			return out
		}
		g := good[l.field]
		if g == "" {
			g = l.good
		}
		// The field's own value, when nothing on the site shows it, can't
		// be seen past its limit either; text of the scan's own can.
		own := marker.MatchString(l.Value)
		seenGood, _, _ := control.shown(l.field, control.values[l.field])
		if l.Kind == kindPrice {
			seenGood, _, _ = control.shown(l.field, l.good)
		}
		if !own && seenGood == "" && !comparable(control, g) {
			r.env.Log.Debug("client limits: the site doesn't show the field", "form", sub.String(), "field", l.field)
			continue
		}
		values, renamed, mark := mint(good)
		for from, to := range renamed {
			l.Value = strings.Replace(l.Value, from, to, 1)
		}
		values[l.field] = l.Value
		if own && !strings.Contains(l.Value, mark) {
			// Its own text marks the record.
			if m := marker.FindString(l.Value); mark == "" {
				mark = m
			}
		}
		s := r.send(ctx, sub, values, mark, known)
		if s == nil {
			continue // refused
		}
		how, shown, p := s.shown(l.field, l.Value)
		if p != nil && !own {
			// Not something every record's page says.
			if h, _, _ := control.shown(l.field, l.Value); h != "" {
				how, p = "", nil
			}
		}
		if p == nil {
			how, shown, p = compare(control, prev, s, l, g)
		}
		prev = s
		if p == nil {
			continue
		}
		out = append(out, proven{limit: l, how: how, where: p.ex.Request.URL.String(), text: shown, ex: s.ex, page: p.ex})
	}
	return out
}

// comparable reports whether the answers to the control show the value.
func comparable(s *sending, v string) bool {
	for _, p := range append(s.pages, s.answer) {
		if p == nil {
			continue
		}
		if _, ok := shows(p.lines, v); ok {
			return true
		}
		for _, vs := range p.inputs {
			if p.fetched() && anySame(vs, v) {
				return true
			}
		}
	}
	return false
}

// compare looks for the value where the control's answer had its own, in
// the same words; or for a total it was added to (a basket's line), since
// the submission before (prev).
func compare(control, prev, s *sending, l limit, good string) (how, shown string, at *page) {
	for _, now := range append(s.pages, s.answer) {
		if now == nil {
			continue
		}
		first := control.sameAs(now)
		if first == nil {
			continue
		}
		// New since the submission before: a total can come to the value by
		// itself (two threes in a basket, when six is the one past its limit).
		last := prev.sameAs(now)
		if line, ok := differ(first, now, l.field, good, l.Value); ok &&
			(last == nil || last == first || !slices.Contains(last.lines, line) && !anySame(last.inputs[l.field], l.Value)) {
			return "the site's answer shows it as it does a value within the limit", line, now
		}
		n, err := strconv.ParseFloat(l.Value, 64)
		if err != nil || l.Kind == kindPrice || last == nil {
			continue
		}
		for _, was := range first.figures(last, l.field, good) {
			total, to := strconv.FormatFloat(was, 'f', -1, 64), strconv.FormatFloat(was+n, 'f', -1, 64)
			if line, ok := differ(last, now, l.field, total, to); ok {
				return "the site's total counts it: " + total + " before, " + to + " after", line, now
			}
		}
	}
	return "", "", nil
}

// sameAs is the submission's page at the same address as p.
func (s *sending) sameAs(p *page) *page {
	if p == s.answer || !p.fetched() {
		return s.answer
	}
	for _, q := range s.pages {
		if q.ex.Request.URL.Path == p.ex.Request.URL.Path {
			return q
		}
	}
	return nil
}

// differ reports that b shows bad where a shows good, in the text or in a
// form's field.
func differ(a, b *page, field, good, bad string) (string, bool) {
	if line := alike(a, b, good, bad); line != "" {
		return line, true
	}
	in := a.inputs[field]
	return bad, b.fetched() && len(in) > 0 && anySame(in, good) && !anySame(in, bad) && anySame(b.inputs[field], bad) && alikeEnough(a, b)
}

var figure = `([-−]?\d[\d,]*(?:\.\d+)?)`

// figures are the numbers that later, another answer from the same page,
// has where p shows good.
func (p *page) figures(later *page, field, good string) []float64 {
	var out []float64
	add := func(s string) {
		if n, err := strconv.ParseFloat(strings.NewReplacer(",", "", "−", "-").Replace(s), 64); err == nil && len(out) < 5 {
			out = append(out, n)
		}
	}
	re := shownAs(good)
	for _, l := range p.lines {
		at := re.FindStringSubmatchIndex(l)
		if at == nil {
			continue
		}
		// The line around the number, up to where its other groups begin.
		shape, err := regexp.Compile(`^` + regexp.QuoteMeta(l[:at[3]]) + `\D{0,3}?` + figure + regexp.QuoteMeta(l[at[4]:]) + `$`)
		if err != nil {
			continue
		}
		for _, x := range later.lines {
			if m := shape.FindStringSubmatch(x); m != nil {
				add(m[1])
			}
		}
	}
	if anySame(p.inputs[field], good) {
		for _, v := range later.inputs[field] {
			add(v)
		}
	}
	return out
}

// alikeEnough reports that the second page doesn't refuse anything the
// first didn't.
func alikeEnough(a, b *page) bool {
	had := map[string]bool{}
	for _, l := range a.lines {
		had[l] = true
	}
	for _, l := range b.lines {
		if !had[l] && complains.MatchString(l) {
			return false
		}
	}
	return true
}

// edit tests a form that edits a record: its page shows what was kept.
// The record is put back afterwards.
func (r *run) edit(ctx context.Context, sub *storing.Submission, fields map[string]htmlx.Field, limits []limit) []proven {
	var out []proven
	orig := map[string]string{}
	sent := false
	for _, l := range limits {
		if ctx.Err() != nil || !r.spend() {
			break
		}
		orig[l.field] = fields[l.field].Value
		sent = true
		ex, _ := r.store.SubmitAsShown(ctx, sub, map[string]string{l.field: l.Value})
		if ex == nil {
			continue
		}
		// Twice: the first may show what was typed, with what's wrong.
		r.kept(ctx, sub)
		now, at := r.kept(ctx, sub)
		if ex.Response.StatusCode < 400 && now != nil && same(now[l.field].Value, l.Value) {
			out = append(out, proven{limit: l, how: "the record's form, fetched afterwards, holds it", where: sub.Page.String(), text: l.Value, ex: ex, page: at})
		}
		if now == nil || now[l.field].Value != orig[l.field] {
			r.putBack(ctx, sub, orig)
		}
	}
	if now, _ := r.kept(ctx, sub); sent && ctx.Err() == nil {
		for k, v := range orig {
			if now == nil || now[k].Value != v {
				if !r.putBack(ctx, sub, orig) {
					r.env.Note("a value tested in " + sub.String() + " may not have been put back: set " + k + " to \"" + cut(v) + "\"")
				}
				break
			}
		}
	}
	return out
}

func (r *run) putBack(ctx context.Context, sub *storing.Submission, orig map[string]string) bool {
	if ex, _ := r.store.SubmitAsShown(ctx, sub, orig); ex == nil {
		return false
	}
	now, _ := r.kept(ctx, sub)
	for k, v := range orig {
		if now == nil || now[k].Value != v {
			return false
		}
	}
	return true
}

// kept is the form as its page now serves it.
func (r *run) kept(ctx context.Context, sub *storing.Submission) (map[string]htmlx.Field, *httpx.Exchange) {
	ex, err := r.store.Get(ctx, sub.Page.String())
	if err != nil || ex.Response.StatusCode >= 400 {
		return nil, nil
	}
	_, forms := htmlx.Parse(ex.Request.URL, ex.Body)
	for _, f := range forms {
		if f.Action != nil && f.Action.Path == sub.Action.Path && strings.EqualFold(f.Method, sub.Method) {
			out := map[string]htmlx.Field{}
			for _, fl := range f.Fields {
				if _, dup := out[fl.Name]; !dup {
					out[fl.Name] = fl
				}
			}
			return out, ex
		}
	}
	return nil, nil
}
