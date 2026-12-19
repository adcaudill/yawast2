package discovery

import (
	"bytes"
	"context"
	_ "embed"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Params{}) }

//go:embed params.txt
var builtinParams string

// Budgets.
var (
	paramBatch    = 40  // names per request
	maxParamNames = 400 // names tried on each page or form
	maxParamPages = 30
	maxParamForms = 15
	maxBisect     = 30 // requests spent finding which name of a batch changed the page
	maxRefused    = 10 // refused API routes tried
)

// Params finds parameters a page or form reads that nothing on the site
// shows: a POST field its form lacks (DVWA's CSP page, high level, reads
// include), a query parameter no link uses. Names are tried 40 at a time,
// each with a value of its own: the common names applications read, and
// the names the site uses elsewhere. A name whose value comes back in the
// page is read; so is one that changes the page (on pages that answer the
// same twice), found by halving the batch. What's found becomes an
// injection point. Pages are tried at every level; forms, which are sent,
// at --level intrusive. Names the safety filter holds (delete, clear,
// logout, ...) and password and session names are never sent, and
// sign-in and account forms aren't tried.
type Params struct{}

func (Params) Meta() engine.Meta {
	return engine.Meta{
		ID:   "discovery.params",
		Name: "Hidden parameters",
		Description: "Finds query parameters and form fields that pages read but nothing on the site shows, by " +
			"sending common and site-wide names in batches, each with its own value, and makes them injection points.",
		// Analysis: after the crawl, before the injection checks.
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Safe,
		Escalates:     []engine.Escalation{{Level: engine.Intrusive, Adds: "Tries hidden field names in forms too, which means sending the forms."}},
		After:         []string{"discovery.render", "discovery.wp-rest"}, // their routes, forms, and API requests
		Tags:          []string{"discovery", "injection"},
		Observes:      []string{"injection.params"},
	}
}

// paramTarget is a request to add names to: a page's GET (its query), or a
// form's submission (its fields).
type paramTarget struct {
	method string
	url    *url.URL   // the page, or the form's action
	page   *url.URL   // the form's page
	form   htmlx.Form // POST: the form
	base   url.Values // the request's own values
	// refused: an API route that answered 401 or 403 without parameters;
	// a name that makes it answer is one it reads.
	refused bool
}

func (t paramTarget) label() string { return t.method + " " + t.url.Path }

var (
	paramName    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,31}$`)
	passwordLike = regexp.MustCompile(`(?i)pass|pwd|secret`)
)

func (Params) Run(ctx context.Context, env *engine.Env) error {
	names := hiddenParamNames(env)
	var found []string
	var pts []inject.Point
	for _, t := range paramTargets(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		for name, how := range mineParams(ctx, env, t, names) {
			found = append(found, t.label()+" "+name+" ("+how+")")
			if p, ok := paramPoint(t, name); ok {
				pts = append(pts, p)
			}
		}
	}
	if len(pts) > 0 {
		facts.AddPoints(env, pts...)
	}
	if len(found) > 0 {
		sort.Strings(found)
		env.Observe(finding.Observation{Kind: "injection.params", Subject: env.Target.String(), Items: found,
			Data: map[string]string{"source": "names sent in batches, each with its own value"}})
	}
	return nil
}

// hiddenParamNames are the names to try: the site's own (its forms', links', and
// APIs'), then the common ones, without those the safety filter holds or
// that hold passwords or sessions.
func hiddenParamNames(env *engine.Env) []string {
	var out []string
	seen := map[string]bool{}
	add := func(n string) {
		n = strings.TrimSpace(n)
		if n == "" || strings.HasPrefix(n, "#") || seen[n] || !paramName.MatchString(n) || len(out) >= maxParamNames {
			return
		}
		seen[n] = true
		if passwordLike.MatchString(n) || sessionLike.MatchString(n) ||
			inject.HazardOf(http.MethodPost, nil, inject.Signals{Names: []string{n}, Labels: []string{n}}).Found() {
			return
		}
		out = append(out, n)
	}
	for _, p := range facts.InjectionPoints(env) {
		switch p.Location {
		case inject.LocQuery, inject.LocForm, inject.LocMultipart, inject.LocJSON:
			add(p.Name)
		}
	}
	for _, n := range strings.Split(builtinParams, "\n") {
		add(n)
	}
	return out
}

// paramTargets are the pages (GET) and, at --level intrusive, the POST
// forms to try names on.
func paramTargets(env *engine.Env) []paramTarget {
	var out []paramTarget
	seen := map[string]bool{}
	var withInputs, others []paramTarget
	for _, ex := range facts.SortedPages(env.KB) {
		u := ex.Request.URL
		ct := strings.ToLower(ex.Response.Header.Get("Content-Type"))
		// HTML pages, and JSON ones (an API's routes, discovery.wp-rest's).
		if ex.Request.Method != http.MethodGet || ex.Response.StatusCode != http.StatusOK ||
			(!strings.Contains(ct, "html") && !strings.Contains(ct, "json")) ||
			!strings.EqualFold(u.Host, env.Target.Host) || !facts.UnderTarget(env, u) || seen["GET "+u.Path] {
			continue
		}
		seen["GET "+u.Path] = true
		t := paramTarget{method: http.MethodGet, url: u, base: u.Query()}
		// Pages that take input first: they're the ones that read more.
		if u.RawQuery != "" || bytes.Contains(bytes.ToLower(ex.Body), []byte("<form")) {
			withInputs = append(withInputs, t)
		} else {
			others = append(others, t)
		}
	}
	for _, t := range append(withInputs, others...) {
		if len(out) < maxParamPages {
			out = append(out, t)
		}
	}
	refused := 0
	for _, ex := range engine.Slice(env.KB, facts.RefusedRoutes) {
		u := ex.Request.URL
		if refused >= maxRefused || ex.Request.Method != http.MethodGet || !strings.EqualFold(u.Host, env.Target.Host) ||
			seen["GET "+u.Path] {
			continue
		}
		seen["GET "+u.Path] = true
		refused++
		out = append(out, paramTarget{method: http.MethodGet, url: u, base: u.Query(), refused: true})
	}
	if !env.Allows(engine.Intrusive) {
		return out
	}
	forms := 0
	for _, f := range engine.Slice(env.KB, facts.Forms) {
		a := f.Form.Action
		if forms >= maxParamForms || a == nil || !strings.EqualFold(f.Form.Method, http.MethodPost) ||
			!strings.EqualFold(a.Host, env.Target.Host) || seen["POST "+a.Path] ||
			strings.EqualFold(strings.TrimSpace(f.Form.Enctype), "multipart/form-data") || inject.FormHazard(f.Form).Found() {
			continue
		}
		account := false
		for _, fld := range f.Form.Fields {
			account = account || fld.Type == "password"
		}
		if account {
			continue // a sign-in or account form
		}
		seen["POST "+a.Path] = true
		forms++
		out = append(out, paramTarget{method: http.MethodPost, url: a, page: f.Page, form: f.Form,
			base: inject.Fill(f.Form.Fields)})
	}
	return out
}

// sendParams sends t with extra names and values added.
func sendParams(ctx context.Context, env *engine.Env, t paramTarget, extra map[string]string) *httpx.Exchange {
	values := url.Values{}
	for k, vs := range t.base {
		values[k] = append([]string(nil), vs...)
	}
	for k, v := range extra {
		values.Set(k, v)
	}
	var req *http.Request
	var err error
	if t.method == http.MethodGet {
		u := *t.url
		u.RawQuery = values.Encode()
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	} else {
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, t.url.String(), strings.NewReader(values.Encode()))
		if err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if t.page != nil {
				req.Header.Set("Origin", t.page.Scheme+"://"+t.page.Host)
				req.Header.Set("Referer", t.page.String())
			}
		}
	}
	if err != nil {
		return nil
	}
	ex, err := env.HTTP.Do(req)
	if err != nil {
		return nil
	}
	return ex
}

// mineParams tries names on t and returns those it reads, with how it
// showed it: "reflected" or "changes the page".
func mineParams(ctx context.Context, env *engine.Env, t paramTarget, names []string) map[string]string {
	if t.refused {
		return mineRefused(ctx, env, t, names)
	}
	a, b := sendParams(ctx, env, t, nil), sendParams(ctx, env, t, nil)
	if a == nil || b == nil || a.Response.StatusCode >= 400 {
		return nil
	}
	cmp := inject.NewComparer(a, b)
	stable := cmp.Same(a, b)
	found := map[string]string{}
	budget := maxBisect
	markers := func(ns []string) (map[string]string, []string) {
		m := map[string]string{}
		var all []string
		for _, n := range ns {
			v := "yw" + strings.ToLower(inject.Letters(8))
			m[n] = v
			all = append(all, v)
		}
		return m, all
	}
	differs := func(ns []string) bool {
		m, all := markers(ns)
		ex := sendParams(ctx, env, t, m)
		return ex != nil && !cmp.Same(ex, a, all...)
	}
	var bisect func(ns []string)
	bisect = func(ns []string) {
		if len(ns) == 0 || budget <= 0 || ctx.Err() != nil {
			return
		}
		if len(ns) == 1 {
			budget--
			if differs(ns) { // again, with another value: not a one-off
				found[ns[0]] = "changes the page"
			}
			return
		}
		half := len(ns) / 2
		for _, part := range [][]string{ns[:half], ns[half:]} {
			if budget <= 0 {
				return
			}
			budget--
			if differs(part) {
				bisect(part)
			}
		}
	}
	// A made-up name no page reads: if it changes the page too, the page
	// shows its own request (phpinfo's REQUEST_URI), and a change says
	// nothing about a name.
	if stable && differs([]string{"yw" + strings.ToLower(inject.Letters(10))}) {
		stable = false
	}
	var unknown []string
	for _, n := range names {
		if !t.base.Has(n) {
			unknown = append(unknown, n)
		}
	}
	var try func(chunk []string)
	try = func(chunk []string) {
		if len(chunk) == 0 || ctx.Err() != nil {
			return
		}
		m, all := markers(chunk)
		ex := sendParams(ctx, env, t, m)
		if ex == nil {
			return
		}
		// Too many names (a 400, 413, or 414): in halves.
		if s := ex.Response.StatusCode; s >= 400 && s != a.Response.StatusCode {
			if len(chunk) > 4 {
				try(chunk[:len(chunk)/2])
				try(chunk[len(chunk)/2:])
			}
			return
		}
		var reflected []string
		for _, n := range chunk {
			v := m[n]
			// Shown alone, not only as name=value (a page that echoes its
			// own URL or form shows every name that way).
			if c := bytes.Count(ex.Body, []byte(v)); c > 0 &&
				c > bytes.Count(ex.Body, []byte(n+"="+v))+bytes.Count(ex.Body, []byte(url.QueryEscape(n)+"="+v)) {
				reflected = append(reflected, n)
			}
		}
		if len(reflected) > max(4, len(chunk)/2) {
			return // the page shows whatever it's sent (phpinfo): it says nothing about any name
		}
		for _, n := range reflected {
			found[n] = "reflected"
		}
		if stable && !cmp.Same(ex, a, all...) {
			var rest []string
			for _, n := range chunk {
				if _, ok := found[n]; !ok {
					rest = append(rest, n)
				}
			}
			bisect(rest)
		}
	}
	for i := 0; i < len(unknown); i += paramBatch {
		try(unknown[i:min(len(unknown), i+paramBatch)])
	}
	return found
}

// mineRefused tries names on a route that refused a request without
// them: a batch it answers (below 400) holds a name it reads, found by
// halving the batch. A route that answers a made-up name too reads none
// in particular, and is left.
func mineRefused(ctx context.Context, env *engine.Env, t paramTarget, names []string) map[string]string {
	opens := func(ns []string) bool {
		m := map[string]string{}
		for _, n := range ns {
			m[n] = "yw" + strings.ToLower(inject.Letters(8))
		}
		ex := sendParams(ctx, env, t, m)
		return ex != nil && ex.Response.StatusCode < 400
	}
	if base := sendParams(ctx, env, t, nil); base == nil || base.Response.StatusCode < 400 ||
		opens([]string{"yw" + strings.ToLower(inject.Letters(10))}) {
		return nil
	}
	found := map[string]string{}
	budget := maxBisect
	var bisect func(ns []string)
	bisect = func(ns []string) {
		if len(ns) == 0 || budget <= 0 || ctx.Err() != nil {
			return
		}
		if len(ns) == 1 {
			found[ns[0]] = "opens the route"
			return
		}
		half := len(ns) / 2
		for _, part := range [][]string{ns[:half], ns[half:]} {
			if budget <= 0 {
				return
			}
			budget--
			if opens(part) {
				bisect(part)
				return // the first half that opens it: one name is enough
			}
		}
	}
	for i := 0; i < len(names) && len(found) == 0 && ctx.Err() == nil; i += paramBatch {
		chunk := names[i:min(len(names), i+paramBatch)]
		if opens(chunk) {
			bisect(chunk)
		}
	}
	return found
}

// paramPoint is the injection point for name, read by t.
func paramPoint(t paramTarget, name string) (inject.Point, bool) {
	source := "params@" + t.url.String()
	var pts []inject.Point
	if t.method == http.MethodGet {
		u := *t.url
		q := u.Query()
		q.Set(name, "1")
		u.RawQuery = q.Encode()
		pts = inject.FromURL(&u, source)
	} else {
		f := t.form
		f.Fields = append(append([]htmlx.Field(nil), f.Fields...), htmlx.Field{Name: name, Type: "text", Value: "1"})
		pts = inject.FromForm(f, source)
	}
	for _, p := range pts {
		if p.Name == name {
			return p, true
		}
	}
	return inject.Point{}, false
}
