package httpx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/adcaudill/yawast2/internal/formintent"
)

// ErrCreationBudget is returned, without sending, for a request to an
// endpoint that has already made CreationBudget records.
var ErrCreationBudget = errors.New("held: the endpoint has made as many records as a scan may (--max-records)")

// creations limits how many records a scan makes through one endpoint.
// Every injection request to a form or API that creates something makes a
// record: a scan of Ghost left 929 collections, of Gitea 658 issues and
// pull requests, and of Mealie, whose records relate to one another (each
// shopping list gets every label), a database that grew by the product,
// and an app at full CPU. A request other than GET or HEAD whose answer is
// 201 Created, or carries an ID the endpoint hasn't answered with before,
// made one. No limit is set by default (it left half the tests of
// BookStack's forms unsent, with findings among them); with --max-records,
// once an endpoint (its method and path, with IDs in the path
// generalized) has made the budget's worth, its requests other than GET
// and HEAD aren't sent. A file uploaded (multipart, answered 2xx) made one
// too.
type creations struct {
	mu      sync.Mutex
	limit   int
	made    map[string]int
	pending map[string]int // operations' calls in flight (WithOperation)
	seenIDs map[string]map[string]bool
	full    map[string]bool
	edit    map[string]bool // endpoints proven to edit one record (edits)
	held    int
	heldBy  map[string]map[string]int // requests held, by check and endpoint
}

// edits records that an endpoint edits a record, whose address changes with
// it: each new address it leads to is the same record's.
func (b *creations) edits(method, path string) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.edit[endpointKey(method, path)] = true
}

// operationKey is the context key of an RPC write operation (WithOperation).
type operationKey struct{}

// recordKey is the context key of the record a request makes (SameRecord).
type recordKey struct{}

// SameRecord marks a request as making (or remaking) the record named
// name: requests to an endpoint naming the same record count against its
// budget once. A check repeating one request (a timed confirmation's
// controls and repeats, the same file uploaded again under the same name,
// which overwrites it) spends one record, not one per request.
func SameRecord(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, recordKey{}, name)
}

func recordOf(req *http.Request) string {
	s, _ := req.Context().Value(recordKey{}).(string)
	return s
}

// WithOperation marks a request as a call of an RPC operation that may
// write (an MCP tool, a gRPC or JSON-RPC method): its calls share one path
// with other operations, and their answers don't say whether they made a
// record, so each successful call counts against the operation's own
// budget, and no more calls are sent than it has left.
func WithOperation(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, operationKey{}, name)
}

func operationOf(req *http.Request) string {
	s, _ := req.Context().Value(operationKey{}).(string)
	return s
}

// callSucceeded reports an RPC call that worked: a 2xx, without a JSON-RPC
// error member, and with gRPC status 0 where there is one.
func callSucceeded(ex *Exchange) bool {
	if ex == nil || ex.Response.StatusCode < 200 || ex.Response.StatusCode >= 300 {
		return false
	}
	for _, h := range []http.Header{ex.Response.Trailer, ex.Response.Header} {
		if st := h.Get("Grpc-Status"); st != "" {
			return strings.TrimSpace(st) == "0"
		}
	}
	body := ex.Raw
	if body == nil {
		body = ex.Body
	}
	return !rpcError.Match(body)
}

// rpcError is a JSON-RPC reply's error member (not null).
var rpcError = regexp.MustCompile(`"error"\s*:\s*\{`)

// pathID is a path segment that is an ID: a number, a UUID, or a long hex
// or base64-ish token.
var pathID = regexp.MustCompile(`^(?:\d+|[0-9a-fA-F-]{32,36}|[0-9a-fA-F]{16,}|[A-Za-z0-9_-]{22,})$`)

// responseID is a JSON answer's first "id" (or "slug", "uuid").
var responseID = regexp.MustCompile(`"(?:id|uuid|slug)"\s*:\s*"?([A-Za-z0-9_.:-]{1,80})`)

type formIntentKey struct{}

// WithFormIntent returns ctx carrying what the form a request sends is for
// (formintent.Classify).
func WithFormIntent(ctx context.Context, intent string) context.Context {
	return context.WithValue(ctx, formIntentKey{}, formintent.Intent(intent))
}

func formIntentOf(ctx context.Context) formintent.Intent {
	i, _ := ctx.Value(formIntentKey{}).(formintent.Intent)
	return i
}

// eachMakesOne reports whether a request redirected to a page with no ID
// made a record each time: an injection payload (WithPoint) to a form that
// creates. A form known for something else (an edit, a sign-in, a search)
// made none; one not known is judged by its path, and its restore.
func eachMakesOne(req *http.Request) bool {
	ctx := req.Context()
	if pointOf(ctx) == "" || ctx.Value(restoringKey{}) != nil {
		return false
	}
	switch formIntentOf(ctx) {
	case formintent.Create:
		return true
	case formintent.Unknown:
		return ctx.Value(restoreKey{}) == nil && !formintent.AuthPath.MatchString(req.URL.Path)
	}
	return false
}

// fragmentID is a record's number at the end of a URL's fragment.
var fragmentID = regexp.MustCompile(`\d+$`)

// endpointKey is a request's method and path, its IDs generalized.
func endpointKey(method, path string) string {
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if pathID.MatchString(s) {
			segs[i] = "{}"
		}
	}
	return strings.ToUpper(method) + " " + strings.Join(segs, "/")
}

func writes(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
}

// allows reports whether a request may be sent, holding one to an endpoint
// whose budget is spent.
func (b *creations) allows(req *http.Request) bool {
	if b == nil || b.limit <= 0 || !writes(req.Method) {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	k := endpointKey(req.Method, req.URL.Path)
	if op := operationOf(req); op != "" {
		// An operation reserves its call, so calls in flight can't take
		// it past its budget.
		k += " (" + op + ")"
		if b.made[k]+b.pending[k] >= b.limit {
			b.full[k] = true
			b.hold(req, k)
			return false
		}
		b.pending[k]++
		return true
	}
	if b.full[k] {
		b.hold(req, k)
		return false
	}
	return true
}

// hold counts a request not sent, for its check. Called with b.mu held.
func (b *creations) hold(req *http.Request, k string) {
	b.held++
	check := CheckOf(req.Context())
	if b.heldBy[check] == nil {
		b.heldBy[check] = map[string]int{}
	}
	b.heldBy[check][k]++
}

type noBudgetKey struct{}

// WithoutCreationBudget returns ctx for requests that put records back
// themselves: they make none, and are never held for the budget.
func WithoutCreationBudget(ctx context.Context) context.Context {
	return context.WithValue(ctx, noBudgetKey{}, true)
}

// record counts a response that made a record: for an operation, a call
// that succeeded.
func (b *creations) record(req *http.Request, ex *Exchange) {
	if b == nil || b.limit <= 0 || !writes(req.Method) {
		return
	}
	method, path := req.Method, req.URL.Path
	if op := operationOf(req); op != "" {
		k := endpointKey(method, path) + " (" + op + ")"
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.pending[k] > 0 {
			b.pending[k]--
		}
		if callSucceeded(ex) {
			b.count(k)
		}
		return
	}
	if ex == nil || ex.Response.StatusCode < 200 || ex.Response.StatusCode >= 400 {
		return
	}
	k := endpointKey(method, path)
	b.mu.Lock()
	defer b.mu.Unlock()
	// A form's Post/Redirect/Get: a redirect to the record made, whose URL
	// holds an ID the endpoint hasn't led to before (NetBox's /dcim/sites/add/
	// to /dcim/sites/12/).
	if ex.Response.StatusCode >= 300 {
		loc, err := ex.Request.URL.Parse(ex.Response.Header.Get("Location"))
		if err != nil || ex.Response.Header.Get("Location") == "" {
			return
		}
		if b.edit[k] && req.Context().Value(restoreKey{}) != nil {
			return // renamed, and put back
		}
		id := ""
		for _, s := range strings.Split(loc.Path, "/") {
			if pathID.MatchString(s) {
				id = s
			}
		}
		// The record's ID in the fragment (WordPress's comment, at
		// /?p=4#comment-123): the post's page each time, a new comment.
		if m := fragmentID.FindString(loc.Fragment); m != "" {
			id = loc.Path + "?" + loc.RawQuery + "#" + m
		}
		if id == "" {
			to, from := strings.TrimSuffix(loc.Path, "/"), strings.TrimSuffix(ex.Request.URL.Path, "/")
			// A payload sent to a create form that leads to a page with no
			// ID (Redmine's news, back to the list it was sent to; its issue
			// categories, to the project's settings: 853 and 255 made by one
			// scan, each counted as the form again, or once): each made one.
			// Not an edit form's (its requests carry how to put it back:
			// WithRestore), nor a sign-in's sent back to try again.
			// (A search posted and sent on to its results, ?q=..., made none.)
			if eachMakesOne(ex.Request) && loc.RawQuery == "" {
				b.count(k)
				return
			}
			if to == from {
				return // the form again (an error), not a record
			}
			if formintent.CreatesPath(from) {
				// A form whose path says it creates (.../labels/new, .../add),
				// sent on to another page (Gitea's new label, back to the
				// list): a record made, with no ID to tell it from the last,
				// so each counts.
				b.count(k)
				return
			}
			// A page the endpoint hasn't led to before, by any name (Gitea's
			// new wiki page, at /wiki/<its title>): a record made. An edit
			// form that always leads back to its record counts once.
			id = to
		}
		if b.seenIDs[k] == nil {
			b.seenIDs[k] = map[string]bool{}
		}
		if b.seenIDs[k]["->"+id] {
			return
		}
		b.seenIDs[k]["->"+id] = true
		b.count(k)
		return
	}
	// Created, or a file uploaded and kept (Mealie's recipe assets: 200,
	// no ID, and a table that grew with every upload).
	made := ex.Response.StatusCode == http.StatusCreated ||
		strings.HasPrefix(strings.ToLower(ex.Request.Header.Get("Content-Type")), "multipart/form-data")
	// An API's answer only: an HTML page's embedded JSON holds IDs of its
	// own (NetBox's edit forms, answered again with errors, were counted).
	isJSON := strings.Contains(strings.ToLower(ex.Response.Header.Get("Content-Type")), "json")
	if m := responseID.FindSubmatch(ex.Body); m != nil && isJSON {
		id := string(m[1])
		if b.seenIDs[k] == nil {
			b.seenIDs[k] = map[string]bool{}
		}
		if !b.seenIDs[k][id] {
			b.seenIDs[k][id] = true
			made = made || len(b.seenIDs[k]) > 1 // the first may be what it acts on
		}
	}
	if made {
		if r := recordOf(req); r != "" {
			if b.seenIDs[k] == nil {
				b.seenIDs[k] = map[string]bool{}
			}
			if b.seenIDs[k]["record:"+r] {
				return // the same record again
			}
			b.seenIDs[k]["record:"+r] = true
		}
		b.count(k)
	}
}

// count records a record made at endpoint k. Called with b.mu held.
func (b *creations) count(k string) {
	b.made[k]++
	if b.made[k] >= b.limit {
		b.full[k] = true
	}
}

// CreationBudget says which endpoints spent the budget, and how many
// requests were held for it.
func (c *Client) CreationBudget() (endpoints []string, held int) {
	b := c.budget
	if b == nil {
		return nil, 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for k := range b.full {
		endpoints = append(endpoints, k)
	}
	sort.Strings(endpoints)
	return endpoints, b.held
}

// HeldRecords lists, for each check, the endpoints (method and path) its
// requests weren't sent to because the budget was spent, with how many.
func (c *Client) HeldRecords() map[string][]string {
	b := c.budget
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	out := map[string][]string{}
	for check, by := range b.heldBy {
		for k, n := range by {
			out[check] = append(out[check], fmt.Sprintf("%s (%d)", k, n))
		}
		sort.Strings(out[check])
	}
	return out
}

// termField is a field (its last name part) whose every new value makes a
// term: a tag, a label, a category, a keyword (Kimai's timesheet form's
// tags[] made a tag of each payload, though the timesheet was refused).
var termField = regexp.MustCompile(`(?i)^(?:tags?|labels?|categor(?:y|ies)|keywords?|topics?)$`)

// allowsTerms counts each new value a request carries in a term field as a
// record made through that field (its endpoint and name), and reports
// whether it's within the budget: past it, a request with a new value
// there isn't sent. A value sent before (the form's own) doesn't count.
func (b *creations) allowsTerms(req *http.Request) bool {
	if b == nil || b.limit <= 0 || !writes(req.Method) || req.Body == nil {
		return true
	}
	ct := strings.ToLower(req.Header.Get("Content-Type"))
	form, isJSON := strings.HasPrefix(ct, "application/x-www-form-urlencoded"), strings.Contains(ct, "json")
	if !form && !isJSON {
		return true
	}
	body, err := io.ReadAll(req.Body)
	_ = req.Body.Close()
	req.Body = io.NopCloser(bytes.NewReader(body))
	if err != nil {
		return true
	}
	values := map[string][]string{}
	if form {
		q, err := url.ParseQuery(string(body))
		if err != nil {
			return true
		}
		for k, vs := range q {
			if termField.MatchString(leafName(k)) {
				values[leafName(k)] = append(values[leafName(k)], vs...)
			}
		}
	} else {
		var doc map[string]any
		if json.Unmarshal(body, &doc) != nil {
			return true
		}
		for k, v := range doc {
			if !termField.MatchString(k) {
				continue
			}
			switch t := v.(type) {
			case string:
				values[k] = append(values[k], t)
			case []any:
				for _, e := range t {
					if s, ok := e.(string); ok {
						values[k] = append(values[k], s)
					}
				}
			}
		}
	}
	if len(values) == 0 {
		return true
	}
	ep := endpointKey(req.Method, req.URL.Path)
	b.mu.Lock()
	defer b.mu.Unlock()
	for name, vs := range values {
		k := ep + " " + strings.ToLower(name)
		if b.seenIDs[k] == nil {
			b.seenIDs[k] = map[string]bool{}
		}
		for _, v := range vs {
			if v == "" || b.seenIDs[k][v] {
				continue
			}
			if b.made[k] >= b.limit {
				b.hold(req, k)
				b.full[k] = true
				return false
			}
			b.seenIDs[k][v] = true
			b.made[k]++
		}
	}
	return true
}

// leafName is a field name's last part: tags in timesheet_edit_form[tags][].
func leafName(name string) string {
	name = strings.TrimSuffix(name, "[]")
	if i := strings.LastIndexByte(strings.TrimSuffix(name, "]"), '['); i >= 0 {
		name = name[i+1:]
	}
	return strings.TrimSuffix(name, "]")
}
