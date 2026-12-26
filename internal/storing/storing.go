// Package storing submits values to the requests of a site that store
// them (forms, query strings, JSON bodies) and fetches the site's pages
// again to see what became of them: the machinery stored cross-site
// scripting and second-order SQL injection share.
//
// It keeps to what's safe to write: sign-in, registration, and password
// forms aren't submitted (a failed sign-in counts toward a lockout, a
// registration makes an account), nor forms that make the server fetch an
// address, nor requests the safety filter holds; an account's own name and
// address, and ids, are left as they are. What it submits is recorded, for
// the note listing what to remove.
package storing

import (
	"bytes"
	"context"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
)

// Submission is one request that stores: a form (fetched fresh before
// each submission, for its tokens), a query string, or a JSON body.
type Submission struct {
	Kind   string // "form", "query", "json"
	Method string
	Action *url.URL
	Page   *url.URL // the form's page
	Points []inject.Point
	key    string // names it across checks (Submissions)
	// pageActions are the actions of the forms on the form's page.
	pageActions map[string]bool
	// moved is where the record the form edits is, when a value submitted
	// changed its address (a title it's made of): its form is there now.
	moved     *url.URL
	formMoved bool // the form was last found there
}

// at is u with the segment a value submitted changed in the record's
// address changed too (/posts/old/edit, for a form sent to /posts/old).
func (s *Submission) at(u *url.URL) *url.URL {
	from, to, in := strings.Split(s.Action.EscapedPath(), "/"), strings.Split(s.moved.EscapedPath(), "/"), strings.Split(u.EscapedPath(), "/")
	for i := range from {
		if from[i] != to[i] && i < len(in) && in[i] == from[i] {
			in[i] = to[i]
		}
	}
	c := *u
	c.RawPath = strings.Join(in, "/")
	if p, err := url.PathUnescape(c.RawPath); err == nil {
		c.Path = p
	}
	return &c
}

// String names the submission (its method and path).
func (s *Submission) String() string { return s.Method + " " + s.Action.Path }

// ButtonFormPoints finds forms behind buttons: a POST form with nothing to
// fill in (MantisBT's "Save Current Filter") whose page holds the form
// that stores. Its action is fetched with GET, which changes nothing (the
// button's POST might: a Watch, an Approve), and the forms there with text
// fields are added. The safety filter applies to the button.
func ButtonFormPoints(ctx context.Context, env *engine.Env) []inject.Point {
	crawled := map[string]bool{}
	for _, ex := range facts.SortedPages(env.KB) {
		crawled[ex.Request.URL.Path] = true
	}
	var out []inject.Point
	fetched := map[string]bool{}
	for _, f := range engine.Slice(env.KB, facts.Forms) {
		form := f.Form
		if form.Method != http.MethodPost || form.Action == nil || !strings.EqualFold(form.Action.Host, env.Target.Host) ||
			crawled[form.Action.Path] || fetched[form.Action.Path] || inject.PageFormHazard(f.Page, form).Found() {
			continue
		}
		fillable := false
		for _, fl := range form.Fields {
			fillable = fillable || TextTypes[fl.Type] && fl.Type != ""
		}
		if fillable || len(fetched) >= 10 {
			continue
		}
		fetched[form.Action.Path] = true
		u := *form.Action
		u.RawQuery = ""
		ex, err := env.HTTP.Get(ctx, u.String())
		if err != nil || ex.Response.StatusCode >= 400 || !IsHTML(ex) {
			continue
		}
		_, forms := htmlx.Parse(ex.Request.URL, ex.Body)
		for _, nf := range forms {
			for _, p := range inject.FromForm(nf, "form@"+ex.Request.URL.String()) {
				if !p.Hazard().Found() {
					out = append(out, p)
				}
			}
		}
	}
	return out
}

// Submissions groups the scan's injection points, and extra ones, into the
// requests that could store them: forms first (where content is stored),
// then JSON bodies, then query strings, each in the order found.
func Submissions(env *engine.Env, extra []inject.Point) []*Submission {
	byKey := map[string]*Submission{}
	var order []string
	for _, p := range append(facts.InjectionPoints(env), extra...) {
		if !env.AllowsPoint(p) || !strings.EqualFold(p.URL.Host, env.Target.Host) {
			continue
		}
		var sub Submission
		switch {
		case (p.Location == inject.LocForm || p.Location == inject.LocMultipart) && strings.Contains(p.Source, "form@"):
			page, err := url.Parse(p.Source[strings.Index(p.Source, "form@")+len("form@"):])
			if err != nil {
				continue
			}
			sub = Submission{Kind: "form", Method: p.Method, Action: p.URL, Page: page}
		case p.Location == inject.LocQuery && p.Method == http.MethodGet:
			u := *p.URL
			u.RawQuery = ""
			sub = Submission{Kind: "query", Method: http.MethodGet, Action: &u}
		case p.Location == inject.LocJSON:
			sub = Submission{Kind: "json", Method: p.Method, Action: p.URL}
		default:
			continue
		}
		if staticAsset.MatchString(sub.Action.Path) {
			continue // a script or style sheet's version parameter
		}
		key := sub.Kind + " " + sub.Method + " " + sub.Action.Scheme + "://" + sub.Action.Host + sub.Action.Path
		if sub.Kind == "json" {
			key += " " + p.Key() // one request per field
		}
		s := byKey[key]
		if s == nil {
			s = &sub
			s.key = key
			byKey[key] = s
			order = append(order, key)
		}
		s.Points = append(s.Points, p)
	}
	out := make([]*Submission, 0, len(order))
	for _, k := range order {
		out = append(out, byKey[k])
	}
	rank := map[string]int{"form": 0, "json": 1, "query": 2}
	sort.SliceStable(out, func(i, j int) bool { return rank[out[i].Kind] < rank[out[j].Kind] })
	return out
}

// Editing reports whether a submission edits one record, which can be set
// again and put back: a form with a field already filled in (a profile, a
// setting), or an API request that replaces (PUT, PATCH). A form whose
// fields are empty creates a record each time (a comment), as does one
// whose path says it creates (.../new, /create, /add), defaults or not.
func Editing(sub *Submission, fields map[string]htmlx.Field) bool {
	switch sub.Kind {
	case "json":
		return sub.Method == http.MethodPut || sub.Method == http.MethodPatch
	case "form":
		// A form whose path says it creates (/repo/create, /labels/new)
		// creates, whatever defaults it shows.
		segs := strings.Split(strings.TrimSuffix(strings.ToLower(sub.Action.Path), "/"), "/")
		if last := segs[len(segs)-1]; last == "new" || last == "create" || last == "add" {
			return false
		}
		if sub.Points[0].Restore != nil {
			return true // its fields may all be empty
		}
		for _, f := range fields {
			switch f.Type {
			case "hidden", "submit", "button", "image", "checkbox", "radio", "file", "password", "select", "select-one", "select-multiple":
				continue
			}
			if f.Value != "" {
				return true
			}
		}
	}
	return false
}

// PageOrJSON accepts pages and JSON responses: an API a page's script
// calls may be where a stored value comes back.
func PageOrJSON(ex *httpx.Exchange) bool {
	return IsHTML(ex) || strings.Contains(strings.ToLower(ex.Response.Header.Get("Content-Type")), "json")
}

// staticAsset is a path of a file a page loads, not a page that stores.
var staticAsset = regexp.MustCompile(`(?i)\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|eot)$`)

// passwordName names a field holding a password.
var passwordName = regexp.MustCompile(`(?i)(?:^|[-_\[]|plain|new|old|current|confirm|repeat)pass(?:word|wd|phrase)?(?:$|[-_\[\]]|\d$)|(?:^|[-_\[])pwd(?:$|[-_\[\]])`)

// accountFlow is a form's path or label that signs in, registers, or
// recovers an account.
var accountFlow = regexp.MustCompile(`(?i)sign[-_ ]?(?:in|up|on)|log[-_ ]?(?:in|on)|register|registration|create[-_ ]account|` +
	`lost[-_ ]?pass|forgot|reset[-_ ]?pass|recover|password`)

// IDField names a field holding a reference: user_id, repoId, id.
// (camelCase only as written: "paid" and "valid" aren't ids).
var IDField = regexp.MustCompile(`(?i:(?:^|[-_\[])ids?\]?$|^uuid$|^guid$)|[a-z]Ids?$`)

// fetchField names a field holding an address the server fetches.
var fetchField = regexp.MustCompile(`(?i)(?:clone|mirror|migrat|import|remote|webhook|hook|callback|feed|fetch|source)[-_]?(?:url|uri|addr|address|link)?$|^(?:url|payload_url|target_url)$`)

// accountField names a field holding an identifier: an account's name or
// address, a repository's or project's name, a slug, an id. Filled in, it
// names something that exists, and changing it renames it. Display text
// (full_name, display_name, a title) isn't one.
var accountField = regexp.MustCompile(`(?i)^(?:user[-_]?name|uname|login|handle|e-?mail|name|slug|.*[-_]slug|` +
	`repo(?:sitory)?[-_]?name|project[-_]?name|.*[-_]?id)$`)

// TextTypes are the form fields that take any text; MarkerTypes take a
// marker in a value of their type (an address, a URL).
var (
	TextTypes   = map[string]bool{"text": true, "textarea": true, "search": true, "": true}
	MarkerTypes = map[string]bool{"email": true, "url": true}
)

// Store submits values and records what it did, for the notes.
type Store struct {
	Env *engine.Env
	// What the store submitted, and what it left alone, and why.
	submitted, passwordForms, fetchForms, heldSubs []string
	// KeepCookies makes the store one visitor: cookies the site sets are
	// sent back, on every request it makes (a basket belongs to its
	// visitor's session). Those of the scan's own session are left to it.
	KeepCookies bool
	jar         map[string]string
}

// Get fetches a page as the store's visitor.
func (st *Store) Get(ctx context.Context, u string) (*httpx.Exchange, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	return st.exchange(req)
}

// exchange sends req, with the visitor's cookies when they're kept.
func (st *Store) exchange(req *http.Request) (*httpx.Exchange, error) {
	if !st.KeepCookies {
		return st.Env.HTTP.Do(req)
	}
	names := make([]string, 0, len(st.jar))
	for n := range st.jar {
		names = append(names, n)
	}
	sort.Strings(names)
	var cookies []string
	for _, n := range names {
		cookies = append(cookies, n+"="+st.jar[n])
	}
	if len(cookies) > 0 {
		for _, c := range strings.Split(req.Header.Get("Cookie"), "; ") {
			if n, _, ok := strings.Cut(c, "="); ok && !slices.Contains(names, n) {
				cookies = append(cookies, c)
			}
		}
		req.Header.Set("Cookie", strings.Join(cookies, "; "))
	}
	ex, err := st.Env.HTTP.Do(req)
	if err != nil {
		return ex, err
	}
	own := st.Env.HTTP.OwnCookies()
	for _, c := range ex.Response.Cookies() {
		if strings.Contains("; "+own, "; "+c.Name+"=") {
			continue
		}
		if c.MaxAge < 0 || c.Value == "" {
			delete(st.jar, c.Name)
			continue
		}
		if st.jar == nil {
			st.jar = map[string]string{}
		}
		st.jar[c.Name] = c.Value
	}
	return ex, nil
}

// New returns a Store for env.
func New(env *engine.Env) *Store { return &Store{Env: env} }

// Prepare reports whether sub may be submitted, and its form's fields as
// now served (none for a query string or a JSON body). Sign-in,
// registration, and password forms, forms that make the server fetch an
// address, and query strings and API requests the safety filter holds as
// submissions are left alone, and noted.
func (st *Store) Prepare(ctx context.Context, sub *Submission) (map[string]htmlx.Field, bool) {
	// Sign-in and registration, by what the form says it does (MantisBT's
	// sign-up asks for no password: it mails one; its sign-in asks for the
	// name first): a submission would be a failed sign-in, or a new account.
	where := sub.Action.Path + " " + strings.Join(sub.Points[0].Context, " ")
	if sub.Page != nil {
		where += " " + sub.Page.Path
	}
	if accountFlow.MatchString(where) {
		st.passwordForms = append(st.passwordForms, sub.String())
		return nil, false
	}
	// Every submission stores something, so a query string or a JSON body
	// is judged as a submission, as a form is: a GET with a password field
	// (DVWA's brute-force sign-in, its password change) is a sign-in or a
	// change of credentials, and the safety filter's submit words apply.
	var names []string
	for _, p := range sub.Points {
		names = append(names, p.Name)
		if passwordName.MatchString(p.Name) {
			st.passwordForms = append(st.passwordForms, sub.String())
			return nil, false
		}
	}
	if sub.Kind != "form" {
		if h := inject.HazardOf(http.MethodPost, sub.Action, inject.Signals{Labels: sub.Points[0].Context, Names: names}); h.Found() {
			st.heldSubs = append(st.heldSubs, sub.String()+" ("+h.String()+")")
			return nil, false
		}
	}
	fields := st.formFields(ctx, sub)
	if sub.Kind == "form" && len(fields) == 0 {
		// The form isn't on its page any more (a toggle that became its
		// opposite, Watch to Unwatch): nothing to fill in.
		return nil, false
	}
	for _, f := range fields {
		if fetchField.MatchString(f.Name) {
			// A form that makes the server fetch an address (a migration's
			// clone URL, a webhook): a value would be sent to another site.
			st.fetchForms = append(st.fetchForms, sub.String())
			return nil, false
		}
		if f.Type == "password" {
			// Sign-in, registration, and password forms: a submission would
			// be a failed sign-in (toward a lockout) or a new account.
			st.passwordForms = append(st.passwordForms, sub.String())
			return nil, false
		}
	}
	return fields, true
}

// LeavesForm reports whether a form is one Prepare leaves alone, by what
// it says and asks for: sign-in, registration, and password forms, and
// those that make the server fetch an address.
func LeavesForm(page *url.URL, f htmlx.Form) bool {
	where := strings.Join(f.Labels, " ")
	if f.Action != nil {
		where += " " + f.Action.Path
	}
	if page != nil {
		where += " " + page.Path + " " + page.Fragment
	}
	if accountFlow.MatchString(where) {
		return true
	}
	for _, fl := range f.Fields {
		if fl.Type == "password" || passwordName.MatchString(fl.Name) || fetchField.MatchString(fl.Name) {
			return true
		}
	}
	return false
}

// Leave reports whether a point's field is left as it is: an account's
// own name or address, filled in (a profile form), which changing would
// rename the account; or an id, a reference and never content.
func Leave(p inject.Point, fields map[string]htmlx.Field) bool {
	f, known := fields[p.Name]
	if known && f.Value != "" && (accountField.MatchString(f.Name) || strings.Contains(f.Autocomplete, "username") ||
		strings.Contains(f.Autocomplete, "email")) {
		return true
	}
	return IDField.MatchString(p.Name)
}

// formFields reads the form's fields (type, maxlength, value) from its
// page.
func (st *Store) formFields(ctx context.Context, sub *Submission) map[string]htmlx.Field {
	out := map[string]htmlx.Field{}
	if sub.Kind != "form" {
		return out
	}
	if fields, _, ok := st.FreshForm(ctx, sub); ok {
		return fieldsByName(fields)
	}
	return out
}

// fieldsByName is a form's fields by name, the first of each.
func fieldsByName(fields []htmlx.Field) map[string]htmlx.Field {
	out := map[string]htmlx.Field{}
	for _, f := range fields {
		if _, seen := out[f.Name]; !seen {
			out[f.Name] = f
		}
	}
	return out
}

// FreshForm fetches the form's page, returning its fields as now served
// (with fresh tokens) and the cookies the page set.
func (st *Store) FreshForm(ctx context.Context, sub *Submission) ([]htmlx.Field, string, bool) {
	action := sub.Action
	sub.formMoved = false
	ex, err := st.Get(ctx, sub.Page.String())
	if err == nil && ex.Response.StatusCode >= 400 && sub.moved != nil {
		action, sub.formMoved = sub.moved, true
		ex, err = st.Get(ctx, sub.at(sub.Page).String())
	}
	if err != nil || ex.Response.StatusCode >= 400 {
		st.Env.Log.Debug("storing: the form's page failed", "page", sub.Page.String(), "err", err)
		return nil, "", false
	}
	var cookies []string
	for _, c := range ex.Response.Cookies() {
		if c.Value != "" && c.MaxAge >= 0 {
			cookies = append(cookies, c.Name+"="+c.Value)
		}
	}
	_, forms := htmlx.Parse(ex.Request.URL, ex.Body)
	if sub.pageActions == nil {
		sub.pageActions = map[string]bool{}
		for _, f := range forms {
			if f.Action != nil {
				sub.pageActions[f.Action.Path] = true
			}
		}
	}
	for _, f := range forms {
		if f.Action != nil && f.Action.Path == action.Path && strings.EqualFold(f.Method, sub.Method) {
			return f.Fields, strings.Join(cookies, "; "), true
		}
	}
	st.Env.Log.Debug("storing: the form isn't on its page", "page", sub.Page.String(), "status", ex.Response.StatusCode,
		"location", ex.Response.Header.Get("Location"), "forms", len(forms))
	return nil, "", false
}

// Submit sends sub with values in place of its fields' own, and returns
// the response and the page a redirect leads to. A JSON submission is
// sent field by field: use SendJSON. A form that edits a record is sent as
// it's shown: its unticked boxes are the record's (Kimai's profile has one
// that asks for a new password at the next page, and one filled-in
// submission ticked it).
func (st *Store) Submit(ctx context.Context, sub *Submission, values map[string]string) (ex, after *httpx.Exchange) {
	if sub.Kind == "form" && sub.Points[0].Restore != nil {
		return st.SubmitAsShown(ctx, sub, values)
	}
	return st.submit(ctx, sub, values, inject.Fill)
}

// SubmitAsShown is Submit with the form's other fields as a browser would
// send them: unchecked boxes left out, and, in a form that edits a record,
// empty fields left empty, so that only values changes. Its text is the
// record's own, as the crawl found it, not the page's: that may show what
// another submission stored since (BookStack's shows the draft its API
// keeps, and saving the page took the draft's name, and moved it).
func (st *Store) SubmitAsShown(ctx context.Context, sub *Submission, values map[string]string) (ex, after *httpx.Exchange) {
	return st.submit(ctx, sub, values, func(fields []htmlx.Field) url.Values {
		edit := sub.Points[0].Restore != nil
		v := inject.AsShown(htmlx.Form{Method: sub.Method, Action: sub.Action, Fields: fields}, edit)
		if edit {
			for name, own := range OwnValues(sub, fieldsByName(fields)) {
				if v.Has(name) {
					v.Set(name, own)
				}
			}
		}
		return v
	})
}

// Original is an edit form's field as the crawl found it: other checks'
// values may be in it by now.
func Original(sub *Submission, f htmlx.Field) string {
	if r := sub.Points[0].Restore; r.Has(f.Name) {
		return r.Get(f.Name)
	}
	return f.Value
}

// OwnValues are the values that put back the record sub edits: its text,
// addresses, and URLs, as the crawl found them.
func OwnValues(sub *Submission, fields map[string]htmlx.Field) map[string]string {
	own := map[string]string{}
	for name, f := range fields {
		if TextTypes[f.Type] || MarkerTypes[f.Type] {
			own[name] = Original(sub, f)
		}
	}
	return own
}

// PutBack submits a record's own values (OwnValues), and reports whether
// the site took them.
func (st *Store) PutBack(ctx context.Context, sub *Submission, own map[string]string) bool {
	ex, _ := st.SubmitAsShown(httpx.WithoutCreationBudget(ctx), sub, own)
	return ex != nil && ex.Response.StatusCode < 400
}

func (st *Store) submit(ctx context.Context, sub *Submission, values map[string]string, fill func([]htmlx.Field) url.Values) (ex, after *httpx.Exchange) {
	var req *http.Request
	var err error
	switch sub.Kind {
	case "query":
		u := *sub.Action
		q := url.Values{}
		for _, p := range sub.Points {
			q.Set(p.Name, p.URL.Query().Get(p.Name))
		}
		for k, v := range values {
			q.Set(k, v)
		}
		u.RawQuery = q.Encode()
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	case "form":
		page, action := sub.Page, sub.Action
		fields, cookies, ok := st.FreshForm(ctx, sub)
		if !ok {
			return nil, nil
		}
		if sub.formMoved {
			page, action = sub.at(sub.Page), sub.moved
		}
		v := fill(fields)
		// The submit button the point was made with (the safe one, where
		// another would delete): servers often act only when it's sent.
		for _, f := range fields {
			if f.Type == "submit" && f.Name != "" && sub.Points[0].Body.Has(f.Name) {
				v.Set(f.Name, sub.Points[0].Body.Get(f.Name))
			}
		}
		for k, val := range values {
			v.Set(k, val)
		}
		multi := false
		for _, p := range sub.Points {
			multi = multi || p.Multipart
		}
		var body []byte
		ctype := "application/x-www-form-urlencoded"
		if multi {
			body, ctype = multipartBody(v, fields)
		} else {
			body = []byte(v.Encode())
		}
		req, err = http.NewRequestWithContext(ctx, sub.Method, action.String(), bytes.NewReader(body))
		if err == nil {
			req.Header.Set("Content-Type", ctype)
			req.Header.Set("Origin", page.Scheme+"://"+page.Host)
			req.Header.Set("Referer", page.String())
			if cookies != "" {
				req.Header.Set("Cookie", cookies)
			}
		}
	default:
		return nil, nil
	}
	if err != nil {
		return nil, nil
	}
	st.submitted = append(st.submitted, sub.String())
	ex, after = st.do(ctx, req)
	if ex == nil {
		return nil, nil
	}
	if to := httpx.MovedTo(ex); to != nil && sub.Kind == "form" {
		sub.moved = to
	}
	// A preview's confirmation (WackoPicko's comment preview, "Create"):
	// submit it, once.
	if next := st.confirmStep(ctx, ex, after, sub); next != nil {
		if cex, cafter := st.do(ctx, next); cex != nil {
			st.submitted = append(st.submitted, next.Method+" "+next.URL.Path)
			return cex, cafter
		}
	}
	return ex, after
}

// SendJSON sends a JSON submission with value in the point's field.
func (st *Store) SendJSON(ctx context.Context, p inject.Point, value string) (*httpx.Exchange, error) {
	req, err := p.Build(ctx, value, inject.Replace)
	if err != nil {
		return nil, err
	}
	st.submitted = append(st.submitted, p.Method+" "+p.URL.Path)
	return st.Env.HTTP.Do(req)
}

// do sends req, and fetches the page a same-host redirect leads to.
func (st *Store) do(ctx context.Context, req *http.Request) (ex, after *httpx.Exchange) {
	ex, err := st.exchange(req)
	if err != nil {
		return nil, nil
	}
	if loc := ex.Response.Header.Get("Location"); loc != "" && ex.Response.StatusCode >= 300 && ex.Response.StatusCode < 400 {
		if next, err := ex.Request.URL.Parse(loc); err == nil && strings.EqualFold(next.Host, st.Env.Target.Host) {
			after, _ = st.Get(ctx, next.String())
		}
	}
	return ex, after
}

// confirmLabel names a button that publishes what was previewed.
var confirmLabel = regexp.MustCompile(`(?i)create|post|publish|confirm|save|add|submit|send|continue|yes`)

// confirmStep finds, in what a submission led to, a form that confirms it:
// a POST to another action, on the site, with nothing to fill in (hidden
// fields and buttons), that the safety filter lets through (a "Cancel"
// that deletes the preview doesn't), whose button says it publishes, and
// that wasn't on the form's page already (a Watch button on every page
// isn't a confirmation).
func (st *Store) confirmStep(ctx context.Context, ex, after *httpx.Exchange, sub *Submission) *http.Request {
	var best *htmlx.Form
	for _, page := range []*httpx.Exchange{ex, after} {
		if page == nil || !IsHTML(page) || best != nil {
			continue
		}
		_, forms := htmlx.Parse(page.Request.URL, page.Body)
		for i := range forms {
			f := forms[i]
			if f.Method != http.MethodPost || f.Action == nil || !strings.EqualFold(f.Action.Host, st.Env.Target.Host) ||
				f.Action.Path == sub.Action.Path {
				continue
			}
			ok := len(f.Fields) > 0
			for _, fl := range f.Fields {
				switch fl.Type {
				case "hidden", "submit", "button", "image":
				default:
					ok = false
				}
			}
			if !ok || inject.FormHazard(f).Found() || !confirmLabel.MatchString(strings.Join(f.Labels, " ")) ||
				sub.pageActions[f.Action.Path] {
				continue
			}
			best = &f
			break
		}
	}
	if best == nil {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, best.Action.String(),
		strings.NewReader(inject.Fill(best.Fields).Encode()))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Referer", ex.Request.URL.String())
	return req
}

// multipartBody encodes values as multipart/form-data, with an empty file
// part for each file input (as a browser sends one with no file chosen).
func multipartBody(v url.Values, fields []htmlx.Field) ([]byte, string) {
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	for k, vs := range v {
		for _, val := range vs {
			_ = mw.WriteField(k, val)
		}
	}
	for _, f := range fields {
		if f.Type == "file" && f.Name != "" {
			h := textproto.MIMEHeader{}
			h.Set("Content-Disposition", `form-data; name="`+partNameEscaper.Replace(f.Name)+`"; filename=""`)
			h.Set("Content-Type", "application/octet-stream")
			_, _ = mw.CreatePart(h)
		}
	}
	_ = mw.Close()
	return b.Bytes(), mw.FormDataContentType()
}

var partNameEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

// Notes notes what the store left alone, and what it submitted: what to
// remove, from what was the test's (what), starting with marker.
func (st *Store) Notes(what, marker string) {
	if len(st.heldSubs) > 0 {
		st.Env.Note("query strings and API requests the safety filter holds as submissions weren't seeded: " +
			strings.Join(SortedUnique(st.heldSubs), ", "))
	}
	if len(st.fetchForms) > 0 {
		st.Env.Note("forms that make the server fetch an address weren't seeded (it would be sent to another site): " +
			strings.Join(SortedUnique(st.fetchForms), ", "))
	}
	if len(st.passwordForms) > 0 {
		st.Env.Note("sign-in, registration, and password forms weren't seeded (a sign-in would fail toward a lockout, a " +
			"registration would make an account): " + strings.Join(SortedUnique(st.passwordForms), ", "))
	}
	if len(st.submitted) > 0 {
		st.Env.Note(what + " through: " + strings.Join(SortedUnique(st.submitted), ", ") +
			"; remove what it left (text starting \"" + marker + "\")")
	}
}

// SortedUnique returns ss sorted, without repeats.
func SortedUnique(ss []string) []string {
	ss = append([]string(nil), ss...)
	sort.Strings(ss)
	var out []string
	for i, s := range ss {
		if i == 0 || s != ss[i-1] {
			out = append(out, s)
		}
	}
	return out
}

// IsHTML reports whether a response is a page (or says nothing of its
// type).
func IsHTML(ex *httpx.Exchange) bool {
	ct := strings.ToLower(ex.Response.Header.Get("Content-Type"))
	return ct == "" || strings.Contains(ct, "html")
}
