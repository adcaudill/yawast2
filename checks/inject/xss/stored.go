package xss

import (
	"bytes"
	"context"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Stored{}) }

const ruleStored = "inject.xss.stored"

// Bounds: the submissions seeded (each a write to the site), the pages
// fetched to find where seeds are shown, and the pages tried per seed.
const (
	maxStoredSubmissions = 50
	maxStoredPages       = 300
	maxSinksPerSeed      = 20
	maxStoredNewPages    = 150
)

// Stored finds stored (persistent) cross-site scripting in three steps:
//
//  1. Seed: every input that can store something (forms, query strings,
//     JSON bodies) is sent once, each field holding a character-survival
//     probe of its own (or, for typed fields, a marker in a value of their
//     type), one submission per form.
//  2. Find where each seed is shown: the crawled pages, the pages the
//     submissions lead to, and new links on them, fetched again. A seed on
//     a page fetched afterwards was stored. The probe shows its context
//     and filtering there.
//  3. Confirm: for each input and page, the payloads its filtering lets
//     through are submitted, and the page is fetched to verify them.
//
// What's submitted stays on the site, seen by its visitors, so every
// payload leaves the page working: inert elements and attributes, and
// script strings joined ('+'), never ended. A script that '<' and '/'
// would end is reported from the seed alone, without sending </script>.
// Whether anyone sees it is checked by fetching the page without the
// scan's session.
type Stored struct{}

func (Stored) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.xss.stored",
		Name: "Stored cross-site scripting",
		Description: "Submits a character-survival probe through each field of each form, query, and JSON body, " +
			"fetches the site's pages again to find where each is shown and what its filtering lets through, then " +
			"confirms with inert markup that leaves the page working; whether anyone sees it is checked without " +
			"the scan's session.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Intrusive,
		Tags:          []string{"injection", "xss", "stored"},
		Rules:         []string{ruleStored},
	}
}

// submission is one request that stores: a form (fetched fresh before
// each submission, for its tokens), a query string, or a JSON body.
type submission struct {
	kind   string // "form", "query", "json"
	method string
	action *url.URL
	page   *url.URL // the form's page
	points []inject.Point
	// pageActions are the actions of the forms on the form's page.
	pageActions map[string]bool
}

// seed is a marker submitted through one field.
type seed struct {
	sub   *submission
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
	url, parent string
	ex          *httpx.Exchange
	// parentLinks are the parent's links when the sink was found (without
	// tokens): after another submission, its links not among them are what
	// that submission made.
	parentLinks map[string]bool
}

func (Stored) Run(ctx context.Context, env *engine.Env) error {
	subs := storedSubmissions(env, buttonFormPoints(ctx, env))
	if len(subs) == 0 {
		return nil
	}
	st := &storedRun{env: env}
	var seeds []*seed
	var followUps []*httpx.Exchange
	sent := 0
	var seeded []*submission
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
	// the page doesn't).
	for _, size := range []seedSize{seedShort, seedPlain} {
		var retry []*seed
		var retryPages []*httpx.Exchange
		for _, sub := range subs {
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
	for _, sd := range seeds {
		if err := ctx.Err(); err != nil {
			return err
		}
		if f := st.exploit(ctx, sd, sinks[sd.token], &skipped); f != nil {
			env.Emit(*f)
		}
	}
	if len(st.heldSubs) > 0 {
		env.Note("query strings and API requests the safety filter holds as submissions weren't seeded: " +
			strings.Join(sortedUnique(st.heldSubs), ", "))
	}
	if len(st.fetchForms) > 0 {
		env.Note("forms that make the server fetch an address weren't seeded (it would be sent to another site): " +
			strings.Join(sortedUnique(st.fetchForms), ", "))
	}
	if len(st.passwordForms) > 0 {
		env.Note("sign-in, registration, and password forms weren't seeded (a sign-in would fail toward a lockout, a " +
			"registration would make an account): " + strings.Join(sortedUnique(st.passwordForms), ", "))
	}
	if len(st.submitted) > 0 {
		env.Note("stored XSS testing submitted test content (markers, then inert markup) through: " +
			strings.Join(sortedUnique(st.submitted), ", ") + "; remove what it left (text starting \"yw\")")
	}
	return nil
}

type storedRun struct {
	env           *engine.Env
	submitted     []string
	passwordForms []string
	fetchForms    []string
	heldSubs      []string
}

func sortedUnique(ss []string) []string {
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

// buttonFormPoints finds forms behind buttons: a POST form with nothing to
// fill in (MantisBT's "Save Current Filter") whose page holds the form
// that stores. Its action is fetched with GET, which changes nothing (the
// button's POST might: a Watch, an Approve), and the forms there with text
// fields are added. The safety filter applies to the button.
func buttonFormPoints(ctx context.Context, env *engine.Env) []inject.Point {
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
			fillable = fillable || textTypes[fl.Type] && fl.Type != ""
		}
		if fillable || len(fetched) >= 10 {
			continue
		}
		fetched[form.Action.Path] = true
		u := *form.Action
		u.RawQuery = ""
		ex, err := env.HTTP.Get(ctx, u.String())
		if err != nil || ex.Response.StatusCode >= 400 || !isHTML(ex) {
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

// storedSubmissions groups the scan's injection points, and extra ones,
// into the requests that could store them.
func storedSubmissions(env *engine.Env, extra []inject.Point) []*submission {
	byKey := map[string]*submission{}
	var order []string
	for _, p := range append(facts.InjectionPoints(env), extra...) {
		if !env.AllowsPoint(p) || !strings.EqualFold(p.URL.Host, env.Target.Host) {
			continue
		}
		var sub submission
		switch {
		case (p.Location == inject.LocForm || p.Location == inject.LocMultipart) && strings.Contains(p.Source, "form@"):
			page, err := url.Parse(p.Source[strings.Index(p.Source, "form@")+len("form@"):])
			if err != nil {
				continue
			}
			sub = submission{kind: "form", method: p.Method, action: p.URL, page: page}
		case p.Location == inject.LocQuery && p.Method == http.MethodGet:
			u := *p.URL
			u.RawQuery = ""
			sub = submission{kind: "query", method: http.MethodGet, action: &u}
		case p.Location == inject.LocJSON:
			sub = submission{kind: "json", method: p.Method, action: p.URL}
		default:
			continue
		}
		if staticAsset.MatchString(sub.action.Path) {
			continue // a script or style sheet's version parameter
		}
		key := sub.kind + " " + sub.method + " " + sub.action.Scheme + "://" + sub.action.Host + sub.action.Path
		if sub.kind == "json" {
			key += " " + p.Key() // one request per field
		}
		s := byKey[key]
		if s == nil {
			s = &sub
			byKey[key] = s
			order = append(order, key)
		}
		s.points = append(s.points, p)
	}
	out := make([]*submission, 0, len(order))
	for _, k := range order {
		out = append(out, byKey[k])
	}
	// Forms first (where content is stored), then JSON bodies, then query
	// strings; in the order found.
	rank := map[string]int{"form": 0, "json": 1, "query": 2}
	sort.SliceStable(out, func(i, j int) bool { return rank[out[i].kind] < rank[out[j].kind] })
	return out
}

// staticAsset is a path of a file a page loads, not a page that stores.
var staticAsset = regexp.MustCompile(`(?i)\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|eot)$`)

// passwordName names a field holding a password.
var passwordName = regexp.MustCompile(`(?i)(?:^|[-_\[])pass(?:word|wd|phrase)?(?:$|[-_\]]|\d$)|(?:^|[-_])pwd(?:$|[-_])`)

// accountFlow is a form's path or label that signs in, registers, or
// recovers an account.
var accountFlow = regexp.MustCompile(`(?i)sign[-_ ]?(?:in|up|on)|log[-_ ]?(?:in|on)|register|registration|create[-_ ]account|` +
	`lost[-_ ]?pass|forgot|reset[-_ ]?pass|recover|password`)

// idField names a field holding a reference: user_id, repoId, id.
// (camelCase only as written: "paid" and "valid" aren't ids).
var idField = regexp.MustCompile(`(?i:(?:^|[-_\[])ids?\]?$|^uuid$|^guid$)|[a-z]Ids?$`)

// fetchField names a field holding an address the server fetches.
var fetchField = regexp.MustCompile(`(?i)(?:clone|mirror|migrat|import|remote|webhook|hook|callback|feed|fetch|source)[-_]?(?:url|uri|addr|address|link)?$|^(?:url|payload_url|target_url)$`)

// accountField names a field holding an identifier: an account's name or
// address, a repository's or project's name, a slug, an id. Filled in, it
// names something that exists, and changing it renames it. Display text
// (full_name, display_name, a title) isn't one.
var accountField = regexp.MustCompile(`(?i)^(?:user[-_]?name|uname|login|handle|e-?mail|name|slug|.*[-_]slug|` +
	`repo(?:sitory)?[-_]?name|project[-_]?name|.*[-_]?id)$`)

// seedSize is how much a seed holds: the whole probe, the short one, or a
// plain marker.
type seedSize int

const (
	seedFull seedSize = iota
	seedShort
	seedPlain
)

// textTypes are the fields a probe goes in whole; markerTypes hold a
// marker in a value of their type.
var (
	textTypes   = map[string]bool{"text": true, "textarea": true, "search": true, "": true}
	markerTypes = map[string]bool{"email": true, "url": true}
)

// seed submits sub once with a seed in each field it can carry one, and
// returns the seeds and the pages the submission led to. Each text field
// gets the whole probe, or the short one, or a plain marker, whichever
// fits its maxlength; plain says plain markers everywhere.
func (st *storedRun) seed(ctx context.Context, sub *submission, size seedSize) ([]*seed, []*httpx.Exchange) {
	var seeds []*seed
	values := map[string]string{}
	// Sign-in and registration, by what the form says it does (MantisBT's
	// sign-up asks for no password: it mails one; its sign-in asks for the
	// name first): a seed would be a failed sign-in, or a new account.
	where := sub.action.Path + " " + strings.Join(sub.points[0].Context, " ")
	if sub.page != nil {
		where += " " + sub.page.Path
	}
	if accountFlow.MatchString(where) {
		st.passwordForms = append(st.passwordForms, sub.method+" "+sub.action.Path)
		return nil, nil
	}
	// Every seed stores something, so a query string or a JSON body is
	// judged as a submission, as a form is: a GET with a password field
	// (DVWA's brute-force sign-in, its password change) is a sign-in or a
	// change of credentials, and the safety filter's submit words apply.
	var names []string
	for _, p := range sub.points {
		names = append(names, p.Name)
		if passwordName.MatchString(p.Name) {
			st.passwordForms = append(st.passwordForms, sub.method+" "+sub.action.Path)
			return nil, nil
		}
	}
	if sub.kind != "form" {
		if h := inject.HazardOf(http.MethodPost, sub.action, inject.Signals{Labels: sub.points[0].Context, Names: names}); h.Found() {
			st.heldSubs = append(st.heldSubs, sub.method+" "+sub.action.Path+" ("+h.String()+")")
			return nil, nil
		}
	}
	fields := st.formFields(ctx, sub)
	if sub.kind == "form" && len(fields) == 0 {
		// The form isn't on its page any more (a toggle that became its
		// opposite, Watch to Unwatch): nothing to fill in.
		return nil, nil
	}
	for _, f := range fields {
		if fetchField.MatchString(f.Name) {
			// A form that makes the server fetch an address (a migration's
			// clone URL, a webhook): a seed would send it to another site.
			st.fetchForms = append(st.fetchForms, sub.method+" "+sub.action.Path)
			return nil, nil
		}
		if f.Type == "password" {
			// Sign-in, registration, and password forms: a seed would be a
			// failed sign-in (toward a lockout) or a new account.
			st.passwordForms = append(st.passwordForms, sub.method+" "+sub.action.Path)
			return nil, nil
		}
	}
	for _, p := range sub.points {
		f, known := fields[p.Name]
		maxLen := f.MaxLength
		// An account's own name or address, filled in (a profile form):
		// changing it renames the account, so it's left as it is.
		if known && f.Value != "" && (accountField.MatchString(f.Name) || strings.Contains(f.Autocomplete, "username") ||
			strings.Contains(f.Autocomplete, "email")) {
			continue
		}
		// An id is a reference, never content, filled in or not.
		if idField.MatchString(p.Name) {
			continue
		}
		switch {
		case sub.kind == "form" && known && markerTypes[f.Type]:
			tok := inject.Token(12)
			v := inject.Plausible(f.Type, tok)
			values[p.Name] = v
			prefix, _, _ := strings.Cut(v, tok)
			seeds = append(seeds, &seed{sub: sub, point: p, token: tok, prefix: prefix})
		case sub.kind != "form" || !known || textTypes[f.Type]:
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
	if sub.kind == "json" {
		for _, sd := range seeds {
			if ex, err := st.sendJSON(ctx, sd.point, values[sd.point.Name]); err == nil {
				exs = append(exs, ex)
			}
		}
		return seeds, exs
	}
	ex, after := st.submit(ctx, sub, values)
	for _, e := range []*httpx.Exchange{ex, after} {
		if e != nil {
			exs = append(exs, e)
		}
	}
	return seeds, exs
}

// formFields reads the form's fields (type, maxlength) from its page.
func (st *storedRun) formFields(ctx context.Context, sub *submission) map[string]htmlx.Field {
	out := map[string]htmlx.Field{}
	if sub.kind != "form" {
		return out
	}
	if fields, _, ok := st.freshForm(ctx, sub); ok {
		for _, f := range fields {
			if _, seen := out[f.Name]; !seen {
				out[f.Name] = f
			}
		}
	}
	return out
}

// freshForm fetches the form's page, returning its fields as now served
// (with fresh tokens) and the cookies the page set.
func (st *storedRun) freshForm(ctx context.Context, sub *submission) ([]htmlx.Field, string, bool) {
	ex, err := st.env.HTTP.Get(ctx, sub.page.String())
	if err != nil || ex.Response.StatusCode >= 400 {
		st.env.Log.Debug("stored: the form's page failed", "page", sub.page.String(), "err", err)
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
		if f.Action != nil && f.Action.Path == sub.action.Path && strings.EqualFold(f.Method, sub.method) {
			return f.Fields, strings.Join(cookies, "; "), true
		}
	}
	st.env.Log.Debug("stored: the form isn't on its page", "page", sub.page.String(), "status", ex.Response.StatusCode,
		"location", ex.Response.Header.Get("Location"), "forms", len(forms))
	return nil, "", false
}

// submit sends sub with values in place of its fields' own, and returns
// the response and the page a redirect leads to.
func (st *storedRun) submit(ctx context.Context, sub *submission, values map[string]string) (ex, after *httpx.Exchange) {
	var req *http.Request
	var err error
	switch sub.kind {
	case "query":
		u := *sub.action
		q := url.Values{}
		for _, p := range sub.points {
			q.Set(p.Name, p.URL.Query().Get(p.Name))
		}
		for k, v := range values {
			q.Set(k, v)
		}
		u.RawQuery = q.Encode()
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	case "form":
		fields, cookies, ok := st.freshForm(ctx, sub)
		if !ok {
			return nil, nil
		}
		v := inject.Fill(fields)
		// The submit button the point was made with (the safe one, where
		// another would delete): servers often act only when it's sent.
		for _, f := range fields {
			if f.Type == "submit" && f.Name != "" && sub.points[0].Body.Has(f.Name) {
				v.Set(f.Name, sub.points[0].Body.Get(f.Name))
			}
		}
		for k, val := range values {
			v.Set(k, val)
		}
		multi := false
		for _, p := range sub.points {
			multi = multi || p.Multipart
		}
		var body []byte
		ctype := "application/x-www-form-urlencoded"
		if multi {
			body, ctype = multipartBody(v, fields)
		} else {
			body = []byte(v.Encode())
		}
		req, err = http.NewRequestWithContext(ctx, sub.method, sub.action.String(), bytes.NewReader(body))
		if err == nil {
			req.Header.Set("Content-Type", ctype)
			req.Header.Set("Origin", sub.page.Scheme+"://"+sub.page.Host)
			req.Header.Set("Referer", sub.page.String())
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
	st.submitted = append(st.submitted, sub.method+" "+sub.action.Path)
	ex, after = st.do(ctx, req)
	if ex == nil {
		return nil, nil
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

// do sends req, and fetches the page a same-host redirect leads to.
func (st *storedRun) do(ctx context.Context, req *http.Request) (ex, after *httpx.Exchange) {
	ex, err := st.env.HTTP.Do(req)
	if err != nil {
		return nil, nil
	}
	if loc := ex.Response.Header.Get("Location"); loc != "" && ex.Response.StatusCode >= 300 && ex.Response.StatusCode < 400 {
		if next, err := ex.Request.URL.Parse(loc); err == nil && strings.EqualFold(next.Host, st.env.Target.Host) {
			after, _ = st.env.HTTP.Get(ctx, next.String())
		}
	}
	return ex, after
}

// onPageBefore reports whether the form's page has a form posting to
// action (fetched when the submission was seeded).
func (st *storedRun) onPageBefore(sub *submission, action string) bool {
	return sub.pageActions[action]
}

// confirmLabel names a button that publishes what was previewed.
var confirmLabel = regexp.MustCompile(`(?i)create|post|publish|confirm|save|add|submit|send|continue|yes`)

// confirmStep finds, in what a submission led to, a form that confirms it:
// a POST to another action, on the site, with nothing to fill in (hidden
// fields and buttons), that the safety filter lets through (a "Cancel"
// that deletes the preview doesn't). Buttons that publish are preferred.
func (st *storedRun) confirmStep(ctx context.Context, ex, after *httpx.Exchange, sub *submission) *http.Request {
	var best *htmlx.Form
	bestScore := -1
	for _, page := range []*httpx.Exchange{ex, after} {
		if page == nil || !isHTML(page) {
			continue
		}
		_, forms := htmlx.Parse(page.Request.URL, page.Body)
		for i := range forms {
			f := forms[i]
			if f.Method != http.MethodPost || f.Action == nil || !strings.EqualFold(f.Action.Host, st.env.Target.Host) ||
				f.Action.Path == sub.action.Path {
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
			// It says it publishes, and wasn't on the form's page already
			// (a Watch button on every page isn't a confirmation).
			if !ok || inject.FormHazard(f).Found() || !confirmLabel.MatchString(strings.Join(f.Labels, " ")) ||
				st.onPageBefore(sub, f.Action.Path) {
				continue
			}
			if bestScore < 1 {
				best, bestScore = &f, 1
			}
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

func (st *storedRun) sendJSON(ctx context.Context, p inject.Point, value string) (*httpx.Exchange, error) {
	req, err := p.Build(ctx, value, inject.Replace)
	if err != nil {
		return nil, err
	}
	st.submitted = append(st.submitted, p.Method+" "+p.URL.Path)
	return st.env.HTTP.Do(req)
}

// findSinks fetches the pages a seed could be shown on and finds every
// seed's: the crawled pages, the pages the submissions led to, and the
// links on those that the crawl didn't see.
func (st *storedRun) findSinks(ctx context.Context, seeds []*seed, followUps []*httpx.Exchange) map[string][]sink {
	var urls []string
	seen := map[string]bool{}
	parentOf := map[string]string{}
	from := ""
	// Known pages share maxStoredPages; pages new since the crawl (found
	// on them) have a budget of their own, so a large site's known pages
	// don't crowd out the pages the submissions made.
	newCount := 0
	add := func(u *url.URL) {
		// Not a link that changes the site: the pages a submission led to
		// list actions (wp-admin's plugin list, its Deactivate links).
		if u == nil || !strings.EqualFold(u.Host, st.env.Target.Host) ||
			(!st.env.Settings.Destructive && inject.HazardOf(http.MethodGet, u, inject.Signals{}).Found()) {
			return
		}
		if from == "" && len(urls)-newCount >= maxStoredPages {
			return
		}
		if from != "" && newCount >= maxStoredNewPages {
			return
		}
		c := *u
		c.Fragment = ""
		k := c.String()
		// A URL holding a seed (the seeding request's own, a link back to
		// it) would show it reflected, not stored.
		for _, sd := range seeds {
			if strings.Contains(k, sd.token) {
				return
			}
		}
		if !seen[k] {
			seen[k] = true
			urls = append(urls, k)
			if from != "" {
				parentOf[k] = from
				newCount++
			}
		}
	}
	// What the submissions led to first: a comment list after posting.
	for _, ex := range followUps {
		if ex.Response.StatusCode < 300 {
			add(ex.Request.URL)
		}
		links, _ := htmlx.ParseLinks(ex.Request.URL, ex.Body)
		for _, l := range links {
			if l.Anchor {
				add(l.URL)
			}
		}
	}
	for _, sd := range seeds {
		add(sd.sub.page)
	}
	crawled := map[string]bool{}
	linksAt := map[string]map[string]bool{} // each fetched page's links, without tokens
	before := map[string]*httpx.Exchange{}  // each page as the crawl saw it
	// One URL per page first, then the same page's other queries (sort
	// orders, alphabet filters): they render the same stored data, and a
	// large site's variants would crowd out its other pages.
	var variants []*url.URL
	firstOf := map[string]bool{}
	for _, ex := range facts.SortedPages(st.env.KB) {
		crawled[ex.Request.URL.String()] = true
		before[ex.Request.URL.String()] = ex
		if ex.Request.Method != http.MethodGet || ex.Response.StatusCode >= 400 || !isHTML(ex) {
			continue
		}
		if p := ex.Request.URL.Path; !firstOf[p] {
			firstOf[p] = true
			add(ex.Request.URL)
		} else {
			variants = append(variants, ex.Request.URL)
		}
	}
	for _, u := range variants {
		add(u)
	}
	out := map[string][]sink{}
	for i := 0; i < len(urls); i++ {
		if ctx.Err() != nil {
			break
		}
		u := urls[i]
		ex, err := st.env.HTTP.Get(ctx, u)
		if err != nil || ex.Response.StatusCode >= 400 || !isHTML(ex) {
			continue
		}
		// Links the crawl didn't see are pages the submissions made (a
		// new comment's own page); so are buttons with nothing to fill in
		// (MantisBT's Edit beside each saved filter), fetched with GET and
		// their hidden fields, unless they look destructive (its Delete).
		// New links: those the page didn't have when the crawl saw it
		// (pagination and sort orders the crawl skipped were there all
		// along); on a page the crawl didn't see, those it didn't follow.
		here := map[string]bool{}
		for _, l := range st.newLinks(ex, nil) {
			here[withoutTokens(l)] = true
		}
		linksAt[u] = here
		from = u
		var old map[string]bool
		if b := before[u]; b != nil {
			old = map[string]bool{}
			for _, ol := range st.newLinks(b, nil) {
				old[withoutTokens(ol)] = true
			}
		}
		for _, nu := range st.newLinks(ex, crawled) {
			if old == nil || !old[withoutTokens(nu)] {
				add(nu)
			}
		}
		from = ""
		for _, sd := range seeds {
			if len(out[sd.token]) < maxSinksPerSeed && bytes.Contains(ex.Body, []byte(sd.token)) {
				out[sd.token] = append(out[sd.token], sink{url: u, parent: parentOf[u], ex: ex, parentLinks: linksAt[parentOf[u]]})
			}
		}
	}
	return out
}

// newLinks are the links and buttons on page that the crawl didn't see:
// pages the submissions made (a new comment's own page; MantisBT's Edit
// beside each saved filter, a button fetched with GET and its hidden
// fields), unless they look destructive (its Delete).
func (st *storedRun) newLinks(page *httpx.Exchange, crawled map[string]bool) []*url.URL {
	var out []*url.URL
	links, forms := htmlx.ParseLinks(page.Request.URL, page.Body)
	for _, l := range links {
		if l.Anchor && !crawled[l.URL.String()] && strings.EqualFold(l.URL.Host, st.env.Target.Host) && st.follow(l) {
			out = append(out, l.URL)
		}
	}
	for _, f := range forms {
		if u := buttonURL(f); u != nil && !crawled[u.String()] && strings.EqualFold(u.Host, st.env.Target.Host) &&
			!inject.FormHazard(f).Found() {
			out = append(out, u)
		}
	}
	return out
}

// tokenParam is a query parameter that changes with every page load (a
// form's security token), and isn't part of what a link points to.
var tokenParam = regexp.MustCompile(`(?i)token|csrf|xsrf|nonce|^_t$|^ts$|timestamp`)

// withoutTokens is u without its token parameters, for comparing links
// across page loads.
func withoutTokens(u *url.URL) string {
	q := u.Query()
	for k := range q {
		if tokenParam.MatchString(k) {
			q.Del(k)
		}
	}
	c := *u
	c.RawQuery = q.Encode()
	return c.String()
}

// buttonURL is a form with nothing to fill in (hidden fields and
// buttons) as a GET of its action with its hidden fields, or nil.
func buttonURL(f htmlx.Form) *url.URL {
	if f.Action == nil {
		return nil
	}
	q := url.Values{}
	for _, fl := range f.Fields {
		switch fl.Type {
		case "hidden":
			q.Set(fl.Name, fl.Value)
		case "submit", "button", "image":
		default:
			return nil
		}
	}
	u := *f.Action
	if len(q) > 0 {
		u.RawQuery = q.Encode()
	}
	return &u
}

// follow reports whether a new link may be fetched: not one that looks
// destructive (deleting, signing out).
func (st *storedRun) follow(l htmlx.Link) bool {
	h := inject.HazardOf(http.MethodGet, l.URL, inject.Signals{Labels: []string{l.Text}, Confirms: l.Confirms})
	return !h.Found()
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
			if r.surv == nil {
				// Nothing known: each page may differ, but a page's other
				// queries (sort orders, view types) are the same template.
				if pu, err := url.Parse(sk.url); err == nil {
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
			where = append(where, pl.sk.url+" "+pl.r.kind+" "+pl.r.surv.Summary())
		}
		st.env.Log.Debug("stored seed shown", "submission", sd.sub.method+" "+sd.sub.action.Path, "field", sd.point.Name,
			"sinks", len(sinks), "places", strings.Join(where, "; "))
	}
	// finish completes a finding shown at the page u (the seed's page, or
	// the page a submission made).
	finish := func(f *finding.Finding, u string, submitted *httpx.Exchange) *finding.Finding {
		f.RuleID = ruleStored
		f.Evidence.Data["shown_at"] = u
		// What the finding rests on: a later submission replaces a field
		// that holds one value (a profile's name), so the seed may be gone.
		proof := f.Evidence.Highlight
		if proof == "" {
			proof = sd.token
		}
		f.Evidence.Data["seen_by"] = st.seenBy(ctx, u, proof)
		if submitted != nil {
			f.Evidence.Related = append(f.Evidence.Related, submitted.Exchange("The submission"))
		}
		return f
	}
	// The seed's own proof, anywhere: free.
	for _, pl := range places {
		if f := seedProof(sd, pl.r, pl.sk); f != nil {
			return finish(f, pl.sk.url, nil)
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
		tried++
		var lastSubmit *httpx.Exchange
		shown := ""
		sk := pl.sk
		s := sender{stored: true, do: func(payload string) (*httpx.Exchange, error) {
			var ex *httpx.Exchange
			if sd.sub.kind == "json" {
				var err error
				if ex, err = st.sendJSON(ctx, sd.point, payload); err != nil {
					return nil, err
				}
			} else {
				ex, _ = st.submit(ctx, sd.sub, map[string]string{sd.point.Name: payload})
			}
			lastSubmit = ex
			shown = sk.url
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
			return finish(f, evidenceURL(f, shown), lastSubmit)
		}
	}
	for _, pl := range places {
		if f := inferred(sd, pl.r, pl.sk); f != nil {
			return finish(f, pl.sk.url, nil)
		}
	}
	return nil
}

// payloadMarker finds the marker a payload carries.
var payloadMarker = regexp.MustCompile(`yw[a-z0-9]{8}`)

// shownAt fetches the page that shows a payload just submitted: the seed's
// page, or, where each submission makes an object of its own (MantisBT's
// saved filters, each with an edit page), the new page that the seed's
// page's parent now links to.
func (st *storedRun) shownAt(ctx context.Context, sk sink, payload string) (*httpx.Exchange, error) {
	ex, err := st.env.HTTP.Get(ctx, sk.url)
	marker := payloadMarker.FindString(payload)
	if err != nil || marker == "" || bytes.Contains(ex.Body, []byte(marker)) || sk.parent == "" {
		return ex, err
	}
	parent, err := st.env.HTTP.Get(ctx, sk.parent)
	if err != nil {
		return ex, nil
	}
	// The new object's page is the sink's kind of page (its path, another
	// id): those first, and the others (a link that switches a view, as
	// MantisBT's set_project.php does) only if none shows the payload.
	var fresh []*url.URL
	for _, u := range st.newLinks(parent, nil) {
		if !sk.parentLinks[withoutTokens(u)] {
			fresh = append(fresh, u)
		}
	}
	sinkPath := ""
	if su, err := url.Parse(sk.url); err == nil {
		sinkPath = su.Path
	}
	sort.SliceStable(fresh, func(i, j int) bool { return fresh[i].Path == sinkPath && fresh[j].Path != sinkPath })
	tried := 0
	for _, u := range fresh {
		if tried++; tried > 30 || ctx.Err() != nil {
			break
		}
		if got, err := st.env.HTTP.Get(ctx, u.String()); err == nil && bytes.Contains(got.Body, []byte(marker)) {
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
// without the scan's session), or signed-in users.
func (st *storedRun) seenBy(ctx context.Context, u, token string) string {
	req, err := http.NewRequestWithContext(httpx.Anonymous(ctx), http.MethodGet, u, nil)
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
