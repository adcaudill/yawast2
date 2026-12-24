// Package mailheader tests forms that send email (contact, feedback, and
// share forms) for email header injection: a line break in a field the
// site writes into a header (the sender's address or name, the subject)
// starts a header of the visitor's own.
package mailheader

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inbox"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Check{}) }

const rule = "inject.email-header"

// maxForms bounds the forms tested: each submission emails the site's
// owner.
const maxForms = 5

// Check fills each form that looks like it sends email (an address field,
// and a message, name, or subject; no password) in the browser, holds the
// request it sends, and sends it again with one field ending in a line
// break and a Cc header naming an address of the scan's inbox, unique to
// the form, field, and line break. An email reaching that address, with it
// in its Cc header, shows the site wrote the field into the email's headers
// as given: anyone can then add recipients (sending spam as the site), or
// headers and a body of their own.
type Check struct{}

func (Check) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.email-header",
		Name: "Email header injection",
		Description: "Submits forms that send email with a line break and a Cc header naming an address of the scan's " +
			"inbox in the address, name, and subject fields, and reports a field whose Cc the email arrived with. " +
			"Needs an inbox (auth.inbox) with plus-addressing or oob.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Intrusive,
		Tags:          []string{"injection", "email", "browser"},
		Rules:         []string{rule},
	}
}

var (
	emailField   = regexp.MustCompile(`(?i)e-?mail`)
	nameField    = regexp.MustCompile(`(?i)name|from`)
	notName      = regexp.MustCompile(`(?i)user ?name|login|company|business|org`)
	subjectField = regexp.MustCompile(`(?i)subject|title|topic|regarding|summary`)
	messageField = regexp.MustCompile(`(?i)message|comment|body|enquiry|inquiry|question|details|feedback|msg|content|text`)
	contactWords = regexp.MustCompile(`(?i)contact|feedback|enquir|inquir|support|message|share|tell a friend|send to a friend|get in touch|write to`)
	searchField  = regexp.MustCompile(`(?i)^(q|s|query|search|keywords?)$`)
)

// candidate is a form that looks like it sends email, and its fields by
// what they ask for.
type candidate struct {
	f                       facts.Form
	email, name, subject    []string
	message, other, choices []string
	types                   map[string]string // input types, by name
	score                   int
}

func (Check) Run(ctx context.Context, env *engine.Env) error {
	cands := candidates(env)
	if len(cands) == 0 {
		return nil
	}
	in := env.Settings.Inbox
	if in == nil {
		env.Note(fmt.Sprintf("email header injection not tested on %d form(s) that send email: it needs an inbox (auth.inbox)", len(cands)))
		return nil
	}
	if in.Address("a") == in.Address("b") {
		env.Note("email header injection not tested: the inbox has one address (it needs plus-addressing or oob, for an address per field)")
		return nil
	}
	pool, done := env.Browser()
	defer done()
	if !pool.Available() {
		env.Note("email header injection not tested: it needs Chrome or Chromium (set --browser)")
		return nil
	}
	mark, err := in.Mark(ctx)
	if err != nil {
		env.Note("email header injection not tested: " + err.Error())
		return nil
	}
	t := &tester{env: env, in: in, pool: pool, from: in.Address("ywm" + inject.Letters(8))}
	func() { // the emails are waited for after
		defer env.BeginWrites(ctx)()
		for _, c := range cands {
			if ctx.Err() != nil {
				break
			}
			t.testForm(ctx, c)
		}
	}()
	if len(t.sent) == 0 {
		return nil
	}
	t.collect(ctx, mark)
	return nil
}

// candidates are the crawled forms that look like they send email, most
// likely first, at most maxForms.
func candidates(env *engine.Env) []candidate {
	var out []candidate
	seen := map[string]bool{}
	for _, f := range engine.Slice(env.KB, facts.Forms) {
		if f.Form.Action == nil || inject.PageFormHazard(f.Page, f.Form).Found() {
			continue
		}
		c := candidate{f: f, types: map[string]string{}}
		var names []string
		bad := false
		for _, fld := range f.Form.Fields {
			if fld.Name == "" || fld.ReadOnly {
				continue
			}
			hint := fld.Name + " " + fld.Label
			c.types[fld.Name] = fld.Type
			switch {
			case fld.Type == "password":
				bad = true
			case fld.Type == "hidden", fld.Type == "submit", fld.Type == "button", fld.Type == "image", fld.Type == "reset", fld.Type == "file":
				continue
			case fld.Type == "checkbox" || fld.Type == "radio" || fld.Type == "select":
				c.choices = append(c.choices, fld.Name)
			case fld.Type == "textarea":
				c.message = append(c.message, fld.Name)
			case fld.Type == "email" || emailField.MatchString(hint):
				c.email = append(c.email, fld.Name)
			case searchField.MatchString(fld.Name) || fld.Type == "search":
				bad = true
			case subjectField.MatchString(hint):
				c.subject = append(c.subject, fld.Name)
			case nameField.MatchString(hint) && !notName.MatchString(hint):
				c.name = append(c.name, fld.Name)
			case messageField.MatchString(hint):
				c.message = append(c.message, fld.Name)
			default:
				c.other = append(c.other, fld.Name)
			}
			names = append(names, fld.Name)
		}
		if bad || len(c.email) == 0 || len(c.message)+len(c.name)+len(c.subject) == 0 {
			continue
		}
		slices.Sort(names)
		key := f.Form.Method + " " + f.Form.Action.Path + " " + strings.Join(names, ",")
		if seen[key] {
			continue
		}
		seen[key] = true
		said := f.Page.Path + " " + f.Form.Action.Path + " " + strings.Join(f.Form.Labels, " ")
		if contactWords.MatchString(said) {
			c.score -= 2
		}
		if len(c.message) > 0 {
			c.score--
		}
		out = append(out, c)
	}
	slices.SortStableFunc(out, func(a, b candidate) int { return a.score - b.score })
	return out[:min(len(out), maxForms)]
}

type tester struct {
	env  *engine.Env
	in   *inbox.Inbox
	pool *browser.Pool
	from string // the address given in address fields that aren't tested
	sent map[string]attempt
}

// attempt is a submission with a Cc of its own.
type attempt struct {
	c                 candidate
	field, kind, crlf string
	payload           string
	ex                *httpx.Exchange
}

// variants are the line breaks tried: CRLF in every field tested, a bare
// LF (which some mailers turn into CRLF) in the address field.
var variants = []struct{ name, brk string }{{"CRLF", "\r\n"}, {"LF", "\n"}}

// value is what a field gets when it isn't the one tested.
func (t *tester) value(c candidate, name string) string {
	switch {
	case slices.Contains(c.email, name):
		return t.from
	case slices.Contains(c.subject, name):
		return "Security scan test"
	case slices.Contains(c.message, name):
		return "This message was sent by a security scan (yawast) testing this form. Please ignore it."
	case slices.Contains(c.name, name):
		return "Scan Tester"
	case slices.Contains(c.choices, name):
		return "on"
	}
	switch c.types[name] {
	case "url":
		return "https://example.com/"
	case "tel":
		return "5555550100"
	case "number", "range":
		return "1"
	case "date":
		return "2000-01-15"
	}
	return "yawast"
}

func (t *tester) testForm(ctx context.Context, c candidate) {
	type target struct{ field, kind string }
	var targets []target
	for _, f := range c.email[:1] {
		targets = append(targets, target{f, "address"})
	}
	if len(c.name) > 0 {
		targets = append(targets, target{c.name[0], "name"})
	}
	if len(c.subject) > 0 {
		targets = append(targets, target{c.subject[0], "subject"})
	}
	for _, tg := range targets {
		for _, v := range variants {
			if v.name == "LF" && tg.kind != "address" {
				continue
			}
			if ctx.Err() != nil {
				return
			}
			t.submit(ctx, c, tg.field, tg.kind, v.name, v.brk)
		}
	}
}

// submit fills c with a marker in field, holds the request, and sends it
// with the marker replaced by the field's value, brk, and a Cc header.
func (t *tester) submit(ctx context.Context, c candidate, field, kind, crlfName, brk string) {
	tab, err := t.pool.NewTab(ctx, nil)
	if err != nil {
		return
	}
	defer tab.Close()
	site := t.env.Target.Hostname()
	tab.SetScope(func(host string) bool { return strings.EqualFold(host, site) })
	if err := tab.Navigate(ctx, c.f.Page.String()); err != nil {
		return
	}
	marker := "ywmk" + inject.Letters(10)
	if kind == "address" {
		marker = t.in.Address(marker)
	}
	values := map[string]string{}
	var names []string
	for _, group := range [][]string{c.email, c.name, c.subject, c.message, c.other, c.choices} {
		for _, n := range group {
			names = append(names, n)
			values[n] = t.value(c, n)
		}
	}
	values[field] = marker
	held, err := tab.HoldSubmit(ctx, func() error { return tab.FillForm(names, values) },
		func(o browser.Outbound) bool { return browser.SubmitRequest(o, site, marker) }, 15*time.Second)
	if err != nil {
		t.env.Log.Debug("email header injection: the form sent nothing to hold", "page", c.f.Page.String(), "err", err)
		return
	}
	cc := t.in.Address("ywh" + inject.Letters(8))
	orig := t.value(c, field)
	payload := orig + brk + "Cc: " + cc + brk + "X-Yawast-Test: "
	req, err := build(ctx, held, marker, payload)
	if err != nil {
		t.env.Log.Debug("email header injection: the marker isn't in the request", "page", c.f.Page.String(), "field", field)
		return
	}
	ex, err := t.env.HTTP.Do(req)
	if err != nil {
		return
	}
	if t.sent == nil {
		t.sent = map[string]attempt{}
	}
	t.sent[strings.ToLower(cc)] = attempt{c: c, field: field, kind: kind, crlf: crlfName, payload: payload, ex: ex}
}

// build makes the held request again with marker replaced by payload: in
// a form body, a JSON body (any string value), a multipart body, or the
// query.
func build(ctx context.Context, h *browser.Held, marker, payload string) (*http.Request, error) {
	u := h.URL
	body := h.Body
	found := false
	if strings.Contains(u, url.QueryEscape(marker)) || strings.Contains(u, marker) {
		pu, err := url.Parse(u)
		if err != nil {
			return nil, err
		}
		q := pu.Query()
		for k, vs := range q {
			for i, v := range vs {
				if v == marker {
					q[k][i] = payload
					found = true
				}
			}
		}
		pu.RawQuery = q.Encode()
		u = pu.String()
	}
	ct := strings.ToLower(h.Header.Get("Content-Type"))
	switch {
	case bytes.Contains(body, []byte(marker)) && strings.Contains(ct, "multipart/"):
		body = bytes.ReplaceAll(body, []byte(marker), []byte(payload))
		found = true
	case strings.Contains(ct, "json"):
		var doc any
		if json.Unmarshal(body, &doc) == nil && replaceString(doc, marker, payload) {
			body, _ = json.Marshal(doc)
			found = true
		}
	case strings.Contains(ct, "x-www-form-urlencoded") || ct == "":
		if v, err := url.ParseQuery(string(body)); err == nil {
			for k, vs := range v {
				for i, s := range vs {
					if s == marker {
						v[k][i] = payload
						found = true
					}
				}
			}
			if found && len(body) > 0 {
				body = []byte(v.Encode())
			}
		}
	}
	if !found {
		return nil, fmt.Errorf("marker not found")
	}
	req, err := http.NewRequestWithContext(httpx.Anonymous(ctx), h.Method, u, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header = h.Header.Clone()
	if h.Cookie != "" {
		req.Header.Set("Cookie", h.Cookie)
	}
	return req, nil
}

// replaceString replaces each string equal to old in doc, at any depth.
func replaceString(doc any, old, v string) bool {
	found := false
	switch d := doc.(type) {
	case map[string]any:
		for k, x := range d {
			if s, ok := x.(string); ok && s == old {
				d[k] = v
				found = true
			} else if replaceString(x, old, v) {
				found = true
			}
		}
	case []any:
		for i, x := range d {
			if s, ok := x.(string); ok && s == old {
				d[i] = v
				found = true
			} else if replaceString(x, old, v) {
				found = true
			}
		}
	}
	return found
}

// collect waits for email to the Cc addresses: each that comes is a field
// that writes headers, reported once per form and field, with the line
// breaks that worked.
func (t *tester) collect(ctx context.Context, mark inbox.Mark) {
	type hit struct {
		a       attempt
		cc      string
		subject string
		breaks  []string
	}
	got := map[string]bool{} // Cc addresses whose email came
	var order []string
	hits := map[string]*hit{} // by form and field
	deadline := time.Now().Add(t.in.Timeout())
	for time.Now().Before(deadline) && ctx.Err() == nil && len(got) < len(t.sent) {
		wctx, cancel := context.WithDeadline(ctx, deadline)
		var addr string
		m, err := t.in.Wait(wctx, mark, func(m *inbox.Message) bool {
			for a := range t.sent {
				if !got[a] && m.SentTo(a) {
					addr = a
					return true
				}
			}
			return false
		})
		cancel()
		if err != nil {
			break
		}
		got[addr] = true
		a := t.sent[addr]
		key := a.c.f.Form.Action.String() + " " + a.field
		h := hits[key]
		if h == nil {
			h = &hit{a: a, cc: addr, subject: m.Subject}
			hits[key] = h
			order = append(order, key)
		}
		if !slices.Contains(h.breaks, a.crlf) {
			h.breaks = append(h.breaks, a.crlf)
		}
	}
	for _, key := range order {
		h := hits[key]
		slices.Sort(h.breaks)
		ev := h.a.ex.Evidence()
		ev.Payload = strconv.Quote(h.a.payload)
		ev.Highlight = h.cc
		ev.Data = map[string]string{"field": h.a.field, "writes": h.a.kind, "line_break": strings.Join(h.breaks, ", "), "cc": h.cc,
			"subject": h.subject, "form_page": h.a.c.f.Page.String(),
			"how": "the form's email arrived with a Cc header naming an address only the injected header gave"}
		t.env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: h.a.ex.Request.URL.String(), Method: h.a.ex.Request.Method, Parameter: h.a.field,
				ParameterIn: "body"},
			Key: h.a.field, Evidence: ev})
	}
}
