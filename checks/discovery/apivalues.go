package discovery

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/apidesc"
	"github.com/adcaudill/yawast2/internal/apisample"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
)

func init() { engine.Register(APIValues{}) }

// APIValues makes the requests an OpenAPI document describes ones the API
// accepts. The document says a repository's issues are at
// /repos/{owner}/{repo}/issues, and seldom names a repository: with
// "test" for both, every request is answered 404 before the parameter
// under test is read, and nothing is tested (a third of the injection
// requests to Gitea and Kimai, half to Mealie).
//
//   - Path parameters take the values of records the API's own lists hold,
//     or that crawled pages' addresses do, once a GET shows they exist.
//   - Optional query parameters that are refused together are sent one at
//     a time.
//   - The fields of a JSON body that the answer refuses take a listed
//     record's value, or are left out.
//
// A request that changes a record (PUT, PATCH, and POST to a record's own
// address) is only ever moved to one the scan made itself: its payloads
// would overwrite anyone else's. Where the scan made none, it keeps the
// document's own sample (often 1).
type APIValues struct{}

const (
	// maxValueRequests bounds the requests made; reaching it is noted.
	maxValueRequests = 1200
	maxCandidates    = 8 // values tried for a path parameter
	maxRecords       = 2 // records kept for one, for those below them
	maxBodyRounds    = 8 // corrections of a JSON body
	maxListItems     = 20
)

func (APIValues) Meta() engine.Meta {
	return engine.Meta{
		ID:   "discovery.api-values",
		Name: "Values an API accepts",
		Description: "Finds real values for the parameters of the operations an OpenAPI document describes (records its lists " +
			"hold), so the injection checks' requests reach the code behind them instead of failing on made-up ones. " +
			"At the intrusive level, corrects refused JSON bodies too; requests that change a record are moved only to one the scan made.",
		Phase:         engine.PhaseAnalysis,
		After:         []string{"discovery.openapi"},
		Intrusiveness: engine.Safe,
		Escalates:     []engine.Escalation{{Level: engine.Intrusive, Adds: "Sends the operations that add records, to learn the values they take."}},
		Tags:          []string{"discovery", "api"},
	}
}

func (APIValues) Run(ctx context.Context, env *engine.Env) error {
	v := &apiValues{env: env, pts: map[string][]inject.Point{}, got: map[string]*apiAnswer{},
		real: map[string][]string{}, own: map[string]string{}, live: map[string]inject.Point{}, unique: map[string]bool{}}
	for _, p := range engine.Slice(env.KB, facts.Points) {
		if strings.HasPrefix(p.Source, "openapi@") {
			k := p.Method + " " + p.URL.String()
			v.pts[k] = append(v.pts[k], p)
		}
	}
	if len(v.pts) == 0 {
		return nil
	}
	for _, op := range engine.Slice(env.KB, facts.APIOperations) {
		if op.URL == nil || !strings.EqualFold(op.URL.Host, env.Target.Host) {
			continue
		}
		v.ops = append(v.ops, newAPIOp(op))
	}
	for _, ex := range facts.SortedPages(env.KB) {
		if ex.Response != nil && ex.Response.StatusCode < 400 {
			v.crawled = append(v.crawled, strings.Trim(ex.Request.URL.EscapedPath(), "/"))
		}
	}
	// Reads first (their lists give the values), then what adds records,
	// then what changes them; the fewer path parameters, the sooner.
	rank := func(o *apiOp) int {
		switch o.Method {
		case http.MethodGet:
			return o.params
		case http.MethodPost:
			return 100 + o.params
		}
		return 200 + o.params
	}
	slices.SortStableFunc(v.ops, func(a, b *apiOp) int { return rank(a) - rank(b) })
	again := func() {
		// What referred to records added since (a cookbook to a category).
		ops := v.refused
		v.refused = nil
		for _, o := range ops {
			if ctx.Err() == nil && len(v.made) > 0 {
				v.operation(ctx, o)
			}
		}
		v.refused = nil
	}
	for i, o := range v.ops {
		if err := ctx.Err(); err != nil {
			return err
		}
		if i > 0 && o.Method != http.MethodPost && v.ops[i-1].Method == http.MethodPost {
			again()
		}
		v.operation(ctx, o)
	}
	engine.Set(env.KB, facts.LivePoints, v.live)
	if v.sent >= maxValueRequests {
		env.Note(fmt.Sprintf("stopped looking for values the API accepts after %d requests: some of its operations are tested with "+
			"made-up ones", maxValueRequests))
	}
	env.Log.Debug("api values", "operations", len(v.ops), "requests", v.sent, "points", len(v.live), "records", len(v.own))
	return nil
}

// apiOp is an operation with its whole path template's segments.
type apiOp struct {
	apidesc.Operation
	tmpl     []string
	params   int
	accepted bool // its body was
}

func newAPIOp(op apidesc.Operation) *apiOp {
	filled := strings.Split(strings.Trim(op.URL.EscapedPath(), "/"), "/")
	own := strings.Split(strings.Trim(op.Path, "/"), "/")
	o := &apiOp{Operation: op}
	if n := len(filled) - len(own); n > 0 {
		o.tmpl = append(o.tmpl, filled[:n]...)
	}
	o.tmpl = append(o.tmpl, own...)
	for _, s := range o.tmpl {
		if strings.Contains(s, "{") {
			o.params++
		}
	}
	return o
}

// apiAnswer is what a GET answered: whether it was accepted, and the
// records in it.
type apiAnswer struct {
	ok    bool
	items []map[string]any
}

type apiValues struct {
	env     *engine.Env
	ops     []*apiOp
	pts     map[string][]inject.Point // by method and URL
	crawled []string
	got     map[string]*apiAnswer // by path and query
	items   []map[string]any      // every record seen
	real    map[string][]string   // a template's paths, resolved
	own     map[string]string     // a record's template: the path of one the scan made
	live    map[string]inject.Point
	sent    int
	unique  map[string]bool // fields refused as another record's already
	made    []madeRecord
	inList  bool     // the body in hand is one of a list's
	refused []*apiOp // whose bodies weren't accepted, or not whole
	lists   []string // the paths of got's lists, in order
}

func joined(segs []string) string { return "/" + strings.Join(segs, "/") }

func isParam(seg string) bool { return strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") }

// do sends a request, within the check's bound.
func (v *apiValues) do(ctx context.Context, method, path string, body []byte, header http.Header) *httpx.Exchange {
	if v.sent >= maxValueRequests || ctx.Err() != nil {
		return nil
	}
	u, err := v.env.Target.Parse(path)
	if err != nil {
		return nil
	}
	var req *http.Request
	if body != nil {
		req, err = http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	} else {
		req, err = http.NewRequestWithContext(ctx, method, u.String(), nil)
	}
	if err != nil {
		return nil
	}
	maps.Copy(req.Header, header)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	v.sent++
	ex, err := v.env.HTTP.Do(req)
	if err != nil {
		return nil
	}
	if ex.Response.StatusCode == http.StatusUnprocessableEntity || ex.Response.StatusCode == http.StatusBadRequest {
		// What the framework says of a bad value names it (internal/stack).
		engine.Append(v.env.KB, facts.ErrorPages, ex)
	}
	return ex
}

// get fetches a path once.
func (v *apiValues) get(ctx context.Context, path string) *apiAnswer {
	if a := v.got[path]; a != nil {
		return a
	}
	a := &apiAnswer{}
	v.got[path] = a
	u, err := v.env.Target.Parse(path)
	if err != nil || (inject.Point{Method: http.MethodGet, URL: u, Location: inject.LocQuery}).Hazard().Found() {
		return a
	}
	ex := v.do(ctx, http.MethodGet, path, nil, http.Header{"Accept": {"application/json"}})
	if ex == nil || ex.Response.StatusCode >= 300 {
		return a
	}
	a.ok = true
	a.items = records(ex.Body)
	v.items = append(v.items, a.items...)
	v.lists = append(v.lists, path)
	return a
}

// records are the objects of a JSON answer's list: the answer itself, or
// a list one or two levels in it ({"data": [...]}); else the one object.
func records(body []byte) []map[string]any {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var doc any
	if dec.Decode(&doc) != nil {
		return nil
	}
	var list func(x any, depth int) []map[string]any
	list = func(x any, depth int) []map[string]any {
		var out []map[string]any
		switch t := x.(type) {
		case []any:
			for _, el := range t {
				if m, ok := el.(map[string]any); ok && len(out) < maxListItems {
					out = append(out, m)
				}
			}
		case map[string]any:
			if depth < 2 {
				for _, k := range slices.Sorted(maps.Keys(t)) {
					if out = list(t[k], depth+1); len(out) > 0 {
						return out
					}
				}
			}
		}
		return out
	}
	if out := list(doc, 0); len(out) > 0 {
		if _, isList := doc.([]any); isList {
			return out
		}
		m, _ := doc.(map[string]any)
		if m["id"] == nil { // a list's envelope, not a record that holds a list
			return out
		}
	}
	if m, ok := doc.(map[string]any); ok {
		return []map[string]any{m}
	}
	return nil
}

// scalar is a JSON value as a path or a parameter holds it; an object is
// the name it goes by (a repository's owner: its login).
func scalar(x any) string {
	switch t := x.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case map[string]any:
		for _, k := range []string{"login", "username", "slug", "id", "name"} {
			if s := scalar(t[k]); s != "" {
				return s
			}
		}
	}
	return ""
}

func squash(s string) string {
	return strings.NewReplacer("_", "", "-", "", ".", "").Replace(strings.ToLower(s))
}

// field is a record's value by name, whatever the case and separators.
func field(m map[string]any, name string) (any, bool) {
	if x, ok := m[name]; ok {
		return x, x != nil
	}
	n := squash(name)
	for _, k := range slices.Sorted(maps.Keys(m)) {
		if squash(k) == n {
			return m[k], m[k] != nil
		}
	}
	return nil, false
}

// paramKeys are the fields of a record that may hold a path parameter's
// value, the likeliest first: customerId is customerId, then id.
func paramKeys(name string) []string {
	keys := []string{name}
	n := squash(name)
	switch {
	case strings.HasSuffix(n, "slug"):
		keys = append(keys, "slug")
	case strings.HasSuffix(n, "name"):
		keys = append(keys, "name", "username", "login")
	case strings.HasSuffix(n, "index"), strings.HasSuffix(n, "number"):
		keys = append(keys, "number", "index", "iid")
	}
	return append(keys, "id", "uuid", "slug", "key", "login", "username", "name", "number")
}

// resolve returns the paths a template's segments stand for, of records
// that exist: none when a parameter has no value a GET confirms.
func (v *apiValues) resolve(ctx context.Context, segs []string) []string {
	last := -1
	for i, s := range segs {
		if isParam(s) {
			last = i
		} else if strings.Contains(s, "{") {
			return nil // part of a segment
		}
	}
	if last < 0 {
		return []string{joined(segs)}
	}
	key := joined(segs[:last+1])
	paths, done := v.real[key]
	if !done {
		first := last
		for first > 0 && isParam(segs[first-1]) {
			first--
		}
		for _, parent := range v.resolve(ctx, segs[:first]) {
			tried := map[string]bool{}
			for _, c := range v.candidates(ctx, segs[:first], parent, segs[first:last+1]) {
				if tried[c] || len(tried) >= maxCandidates || len(paths) >= maxRecords {
					continue
				}
				tried[c] = true
				if p := strings.TrimSuffix(parent, "/") + "/" + c; v.exists(ctx, segs[:last+1], p) {
					paths = append(paths, p)
				}
			}
		}
		v.real[key] = paths
	}
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = strings.TrimSuffix(p+joined(segs[last+1:]), "/")
	}
	return out
}

// exists reports whether a GET the document describes, of the record or
// of a list below it, is accepted at path.
func (v *apiValues) exists(ctx context.Context, segs []string, path string) bool {
	tries := 0
	for _, exact := range []bool{true, false} {
		for _, o := range v.ops {
			if o.Method != http.MethodGet || len(o.tmpl) < len(segs) || joined(o.tmpl[:len(segs)]) != joined(segs) ||
				(len(o.tmpl) == len(segs)) != exact || slices.ContainsFunc(o.tmpl[len(segs):], func(s string) bool { return strings.Contains(s, "{") }) {
				continue
			}
			tail := ""
			if !exact {
				tail = joined(o.tmpl[len(segs):])
			}
			if v.get(ctx, path+tail).ok {
				return true
			}
			if tries++; exact || tries >= 3 {
				return false
			}
		}
	}
	return false
}

// candidates are values for a run of path parameters below parent (whose
// template is segs): from the lists there, from any record with the
// parameter's own field, and from crawled pages' addresses.
func (v *apiValues) candidates(ctx context.Context, segs []string, parent string, run []string) []string {
	var out []string
	add := func(s string) {
		if s != "" && len(s) <= 200 {
			out = append(out, s)
		}
	}
	name := strings.Trim(run[0], "{}")
	if len(run) > 1 {
		// Several at once ({owner}/{repo}): a record's own path (full_name,
		// path_with_namespace), or a page's.
		for _, m := range v.items {
			for _, k := range slices.Sorted(maps.Keys(m)) {
				s, _ := m[k].(string)
				if n := squash(k); (strings.Contains(n, "name") || strings.Contains(n, "path")) && !strings.ContainsAny(s, " :?#") &&
					strings.Count(s, "/") == len(run)-1 && !strings.HasPrefix(s, "/") && !strings.HasSuffix(s, "/") {
					add((&url.URL{Path: s}).EscapedPath())
				}
			}
		}
		for _, c := range v.crawled {
			if ps := strings.Split(c, "/"); len(ps) >= len(run) {
				add(strings.Join(ps[:len(run)], "/"))
			}
		}
		return slices.Compact(out)
	}
	var near []map[string]any
	for _, o := range v.ops {
		if o.Method != http.MethodGet || len(o.tmpl) < len(segs) || joined(o.tmpl[:len(segs)]) != joined(segs) ||
			slices.ContainsFunc(o.tmpl[len(segs):], func(s string) bool { return strings.Contains(s, "{") }) || len(o.tmpl) > len(segs)+1 {
			continue
		}
		near = append(near, v.get(ctx, strings.TrimSuffix(parent+joined(o.tmpl[len(segs):]), "/")).items...)
	}
	for _, k := range paramKeys(name) {
		for _, m := range near[:min(len(near), 3)] {
			if x, ok := field(m, k); ok {
				add(url.PathEscape(scalar(x)))
			}
		}
	}
	for _, m := range v.items {
		if x, ok := field(m, name); ok {
			add(url.PathEscape(scalar(x)))
		}
		if len(out) > 4*maxCandidates {
			break
		}
	}
	if len(segs) > 0 {
		for _, c := range v.crawled {
			ps := strings.Split(c, "/")
			if i := slices.Index(ps, segs[len(segs)-1]); i >= 0 && i+1 < len(ps) {
				add(ps[i+1])
			}
		}
	}
	return out
}

// lastParam is the index of the last path parameter, or -1.
func (o *apiOp) lastParam() int {
	for i := len(o.tmpl) - 1; i >= 0; i-- {
		if strings.Contains(o.tmpl[i], "{") {
			return i
		}
	}
	return -1
}

// hasList reports whether the document has a GET at the operation's own
// path: a POST there adds to a list.
func (v *apiValues) hasList(o *apiOp) bool {
	return slices.ContainsFunc(v.ops, func(x *apiOp) bool { return x.Method == http.MethodGet && joined(x.tmpl) == joined(o.tmpl) })
}

// madeUp are the values apidesc sends for a parameter the document gives
// no example, default, or choice of.
var madeUp = map[string]bool{"test": true, "1": true, "1.5": true, "true": true, "00000000-0000-4000-8000-000000000001": true}

// documented reports whether the operation's path holds the document's own
// examples, which its author picked, rather than made-up values.
func (*apiValues) documented(o *apiOp) bool {
	filled := strings.Split(strings.Trim(o.URL.EscapedPath(), "/"), "/")
	if len(filled) != len(o.tmpl) {
		return false
	}
	for i, s := range o.tmpl {
		if strings.Contains(s, "{") && madeUp[filled[i]] {
			return false
		}
	}
	return true
}

// path is the path to send an operation to, or "" to leave it as it is.
func (v *apiValues) path(ctx context.Context, o *apiOp) string {
	i := o.lastParam()
	if i < 0 {
		return o.URL.EscapedPath()
	}
	if o.Method == http.MethodGet {
		if v.documented(o) && v.get(ctx, o.URL.EscapedPath()).ok {
			return o.URL.EscapedPath()
		}
		if ps := v.resolve(ctx, o.tmpl); len(ps) > 0 {
			return ps[0]
		}
		return ""
	}
	// A record the scan made; else, for what only adds to a list, any.
	if p := v.own[joined(o.tmpl[:i+1])]; p != "" {
		return strings.TrimSuffix(p+joined(o.tmpl[i+1:]), "/")
	}
	if o.Method == http.MethodPost && i < len(o.tmpl)-1 && v.hasList(o) {
		if v.documented(o) && v.get(ctx, o.URL.EscapedPath()).ok {
			return o.URL.EscapedPath()
		}
		if ps := v.resolve(ctx, o.tmpl); len(ps) > 0 {
			return ps[0]
		}
	}
	return ""
}

// operation finds the values of one operation, and keeps its points with
// them.
func (v *apiValues) operation(ctx context.Context, o *apiOp) {
	pts := v.pts[o.Method+" "+o.URL.String()]
	path := v.path(ctx, o)
	if path == "" {
		return
	}
	if o.Method == http.MethodGet && o.params == 0 {
		v.get(ctx, path) // its list, for the others
	}
	if len(pts) == 0 {
		return
	}
	moved := make([]inject.Point, 0, len(pts))
	for _, p := range pts {
		u, err := o.URL.Parse(path)
		if err != nil {
			return
		}
		u.RawQuery = p.URL.RawQuery
		p.URL = u
		if p.Location == inject.LocPath {
			segs := strings.Split(u.EscapedPath(), "/")
			if p.Segment <= 0 || p.Segment >= len(segs) {
				return
			}
			p.Value, _ = url.PathUnescape(segs[p.Segment])
		}
		if p.Hazard().Found() {
			return // with its real name, one to leave alone
		}
		moved = append(moved, p)
	}
	switch {
	case o.Method == http.MethodGet:
		moved = v.query(ctx, path, moved)
	case v.env.Allows(engine.Intrusive) && len(moved[0].JSON) > 0:
		if moved = v.body(ctx, o, path, moved); moved == nil {
			return
		}
	}
	for i, p := range moved {
		v.live[pts[i].Key()] = p
	}
}

// query sends a GET's query parameters one at a time where they're refused
// together, with those the document requires.
func (v *apiValues) query(ctx context.Context, path string, pts []inject.Point) []inject.Point {
	if pts[0].URL.RawQuery == "" || v.get(ctx, path+"?"+pts[0].URL.RawQuery).ok {
		return pts
	}
	required := url.Values{}
	for _, p := range pts {
		if p.Location == inject.LocQuery && p.Rule.Required {
			required.Set(p.Name, p.Value)
		}
	}
	at := func(q url.Values) string {
		if len(q) == 0 {
			return path
		}
		return path + "?" + q.Encode()
	}
	if !v.get(ctx, at(required)).ok {
		return pts // refused for another reason
	}
	out := slices.Clone(pts)
	for i, p := range out {
		u := *p.URL
		q := maps.Clone(required)
		if p.Location == inject.LocQuery {
			vals := append([]string{p.Value}, v.known(nil, p.Name)...)
			if p.Value == "test" { // text, says the document: often a date (begin, modified_after)
				vals = append(vals, "2026-01-01T00:00:00", "2026-01-01")
			}
			for _, val := range vals {
				q.Set(p.Name, val)
				if v.get(ctx, at(q)).ok {
					out[i].Value = val
					break
				}
				q.Set(p.Name, p.Value)
			}
		}
		u.RawQuery = q.Encode()
		out[i].URL = &u
	}
	return out
}

// known are values records seen hold for a name: the given ones first.
func (v *apiValues) known(near []map[string]any, name string) []string {
	var out []string
	for _, m := range append(slices.Clone(near), v.items...) {
		if x, ok := field(m, name); ok {
			if s := scalar(x); s != "" && len(s) < 200 && !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
		if len(out) >= 2 {
			break
		}
	}
	return out
}

// body corrects a JSON body until the operation accepts it, and remembers
// the record it made.
func (v *apiValues) body(ctx context.Context, o *apiOp, path string, pts []inject.Point) []inject.Point {
	doc := decodeObject(pts[0].JSON)
	if doc == nil {
		if in := unlisted(pts); in != nil && !v.inList {
			// A list of records, as bulk operations take: its first.
			v.inList = true
			out := v.body(ctx, o, path, in)
			v.inList = false
			return listed(pts, out)
		}
		return pts
	}
	var near []map[string]any
	if a := v.got[path]; a != nil {
		near = a.items
	}
	if o.lastParam() < 0 && o.Method != http.MethodPost {
		// Records changed at their list's address, by the ID in the body:
		// only one the scan made.
		near = nil
		for _, r := range v.made {
			if r.list == path {
				near = []map[string]any{r.record}
			}
		}
	}
	required := map[string]bool{}
	for _, p := range pts {
		if k, ok := topKey(p); ok && p.Rule.Required {
			required[k] = true
		}
	}
	for k := range v.unique {
		if !required[k] {
			delete(doc, k)
		}
	}
	best, fewest := doc, -1
	tried := map[string]int{}
	reduced, accepted, ok, whole := false, false, false, false
	lacking := false             // a guessed record was left out
	guessed := map[string]bool{} // top-level fields correct gave a value
	sample := doc
	for round := range maxBodyRounds {
		b, err := json.Marshal(doc)
		if err != nil {
			return pts
		}
		sent := b
		if v.inList {
			sent = slices.Concat([]byte("["), b, []byte("]"))
		}
		ex := v.do(ctx, o.Method, path, sent, pts[0].Header)
		if ex == nil {
			break
		}
		if ex.Response.StatusCode < 300 {
			best, ok = doc, true
			v.remember(ctx, o, path, ex)
			if accepted || o.Method != http.MethodPost {
				break
			}
			// Once more: every test sends it again, and a value no two
			// records may share (a customer's number) is refused then.
			accepted = true
			continue
		}
		if round > 0 && len(guessed) == 0 && !whole && len(near) > 0 && v.mine(o) && ex.Response.StatusCode != http.StatusNotFound {
			// The record as it is, last: with what the description leaves
			// out, too.
			whole = true
			doc = maps.Clone(near[0])
			continue
		}
		if s := ex.Response.StatusCode; s != http.StatusBadRequest && s != http.StatusUnprocessableEntity && s != http.StatusConflict &&
			(s < 500 || len(guessed) == 0) {
			break // not for what the body holds
		}
		bad := refused(ex.Body, doc)
		if accepted {
			doc = maps.Clone(doc)
			dropped := false
			for _, k := range bad {
				if !required[k] {
					v.unique[k], dropped = true, true
					delete(doc, k)
				}
			}
			if !dropped {
				break // one it can't do without: only its own tests get through
			}
			continue
		}
		v.env.Log.Debug("refused body", "method", o.Method, "path", path, "status", ex.Response.StatusCode, "sent", string(b), "fields", bad)
		errs := fieldErrors(ex.Body)
		if v.inList {
			errs = ofFirst(errs)
		}
		if n := max(len(bad), len(errs)); fewest < 0 || (n > 0 && n < fewest) {
			best, fewest = doc, n
		}
		doc = decodeObject(b)
		if own := v.mine(o) && len(near) > 0; len(guessed) > 0 && (len(errs) == 0 || round >= 3) {
			// Valid now, but not together, or not to be had: what the
			// record holds already, or none of what was guessed.
			// Records within it first: a new one may lack what only the
			// API knows, where the ID of one that's there does no harm.
			record := func(k string) bool {
				switch doc[k].(type) {
				case map[string]any, []any:
					return true
				}
				return false
			}
			inner := slices.ContainsFunc(slices.Collect(maps.Keys(guessed)), record)
			for k := range guessed {
				if inner && !record(k) {
					continue
				}
				delete(guessed, k)
				var x any
				there := false
				if own {
					x, there = near[0][k]
				}
				if there {
					doc[k] = x
				} else if !required[k] {
					delete(doc, k)
					lacking = true
				}
			}
			continue
		}
		if len(errs) > 0 && v.correct(o, doc, sample, near, errs, tried, guessed) {
			continue
		}
		if len(bad) == 0 {
			// It doesn't say which: only what's required, once.
			if reduced {
				break
			}
			reduced = true
			for _, p := range pts {
				if k, ok := topKey(p); ok && !p.Rule.Required {
					delete(doc, k)
				}
			}
			if len(doc) == 0 {
				break
			}
			continue
		}
		for _, k := range bad {
			alts := v.known(near, k)
			if o.Method != http.MethodPost && ownID([]any{k}) && !v.mine(o) {
				alts = nil // the ID of a record that isn't the scan's
			}
			if _, ok := doc[k].(string); ok && taken.Match(ex.Body) {
				// Refused as used already, perhaps: one no record has.
				alts = append([]string{"yw" + strings.ToLower(inject.Letters(8))}, alts...)
			}
			if s, ok := doc[k].(string); ok {
				if a := apisample.String(k, ""); a != s && a != "test" {
					alts = append(alts, a)
				}
			}
			if n := tried[k]; n < len(alts) {
				doc[k] = asWas(alts[n], near, v.items, k)
			} else {
				delete(doc, k)
			}
			tried[k]++
		}
	}
	if !ok || lacking {
		v.refused = append(v.refused, o)
	}
	if !ok && o.accepted {
		return nil // it was, before
	}
	o.accepted = ok
	return withBody(pts, best)
}

// asWas is a known value in the type a record holds it in.
func asWas(s string, near, items []map[string]any, k string) any {
	for _, m := range append(slices.Clone(near), items...) {
		if x, ok := field(m, k); ok && scalar(x) == s {
			if n, isNum := x.(json.Number); isNum {
				return n
			}
			if o, isObj := x.(map[string]any); isObj {
				if n, isNum := o["id"].(json.Number); isNum {
					return n // a reference, sent as its ID
				}
			}
			return s
		}
	}
	return s
}

func decodeObject(b []byte) map[string]any {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var m map[string]any
	if dec.Decode(&m) != nil {
		return nil
	}
	return m
}

func topKey(p inject.Point) (string, bool) {
	if p.Location != inject.LocJSON || len(p.JSONPath) == 0 {
		return "", false
	}
	k, ok := p.JSONPath[0].(string)
	return k, ok
}

// withBody gives the points a corrected body. A point whose field it
// lacks, or holds in another shape, gets its own back.
func withBody(pts []inject.Point, doc map[string]any) []inject.Point {
	out := slices.Clone(pts)
	for i, p := range out {
		d := maps.Clone(doc)
		if k, ok := topKey(p); ok {
			if s := scalarAt(d, p.JSONPath); s != "" {
				out[i].Value = s
			} else {
				d[k] = decodeObject(p.JSON)[k]
			}
		}
		if b, err := json.Marshal(d); err == nil {
			out[i].JSON = b
		}
	}
	return out
}

// scalarAt is the string or number at a JSON path, or "".
func scalarAt(doc any, path []any) string {
	for _, el := range path {
		switch k := el.(type) {
		case string:
			m, _ := doc.(map[string]any)
			doc = m[k]
		case int:
			l, _ := doc.([]any)
			if k >= len(l) {
				return ""
			}
			doc = l[k]
		}
	}
	if _, isObj := doc.(map[string]any); isObj {
		return ""
	}
	return scalar(doc)
}

// taken matches an error for a value another record has.
var taken = regexp.MustCompile(`(?i)\b(?:already|taken|unique|exists|duplicate|in use)\b`)

// echoes are an error's fields that repeat what was sent.
var echoes = map[string]bool{"input": true, "value": true, "body": true, "request": true, "ctx": true, "url": true, "rejectedvalue": true}

// refused are the body's fields an error answer names: as a key with
// something in it ({"name": ["is too short"]}), or in its text
// ({"loc": ["body", "name"]}, "name: is required").
func refused(body []byte, doc map[string]any) []string {
	var ans any
	if json.Unmarshal(body, &ans) != nil {
		return nil
	}
	named := map[string]bool{}
	word := map[string]*regexp.Regexp{}
	for k := range doc {
		if len(k) > 1 {
			word[k] = regexp.MustCompile(`(?i)(?:^|[^\w])` + regexp.QuoteMeta(k) + `(?:$|[^\w])`)
		}
	}
	// Symfony's forms list every field, those with nothing wrong too:
	// {"members": {"children": [{}]}}.
	var empty func(x any) bool
	empty = func(x any) bool {
		switch t := x.(type) {
		case nil:
			return true
		case map[string]any:
			for _, el := range t {
				if !empty(el) {
					return false
				}
			}
			return true
		case []any:
			return !slices.ContainsFunc(t, func(el any) bool { return !empty(el) })
		case string:
			return t == ""
		}
		return false
	}
	var walk func(x any, depth int)
	walk = func(x any, depth int) {
		if depth > 8 {
			return
		}
		switch t := x.(type) {
		case map[string]any:
			for k, val := range t {
				if echoes[squash(k)] || empty(val) {
					continue
				}
				for f := range word {
					if squash(k) == squash(f) {
						named[f] = true
					}
				}
				walk(val, depth+1)
			}
		case []any:
			for _, el := range t {
				walk(el, depth+1)
			}
		case string:
			for f, re := range word {
				if re.MatchString(t) {
					named[f] = true
				}
			}
		}
	}
	walk(ans, 0)
	out := make([]string, 0, len(named))
	for k := range named {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// remember keeps the path of the record a POST made, for the operations
// that change one.
func (v *apiValues) remember(ctx context.Context, o *apiOp, path string, ex *httpx.Exchange) {
	if o.Method != http.MethodPost {
		return
	}
	made := answered(ex.Response, ex.Body)
	if made != nil && made["id"] == nil {
		// Within an envelope: {"createdItems": [{"id": ...}], ...}.
		if in := records(ex.Body); len(in) > 0 && in[0]["id"] != nil {
			made = in[0]
		}
	}
	if made == nil {
		return
	}
	v.made = append(v.made, madeRecord{path, made})
	for _, child := range v.ops {
		n := len(o.tmpl)
		if len(child.tmpl) <= n || joined(child.tmpl[:n]) != joined(o.tmpl) || !isParam(child.tmpl[n]) {
			continue
		}
		key := joined(child.tmpl[:n+1])
		if v.own[key] != "" {
			return
		}
		for _, k := range paramKeys(strings.Trim(child.tmpl[n], "{}")) {
			x, ok := field(made, k)
			s := scalar(x)
			if !ok || s == "" {
				continue
			}
			p := path + "/" + url.PathEscape(s)
			// Asked for before it was made, perhaps, and not there.
			maps.DeleteFunc(v.got, func(k string, a *apiAnswer) bool { return !a.ok && (k == p || strings.HasPrefix(k, p+"/")) })
			if v.exists(ctx, child.tmpl[:n+1], p) {
				v.own[key] = p
				return
			}
		}
	}
}
