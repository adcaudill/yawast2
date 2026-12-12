package httpx

import (
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// ErrCreationBudget is returned, without sending, for a request to an
// endpoint that has already made CreationBudget records.
var ErrCreationBudget = errors.New("held: the endpoint has made as many records as a scan may (--destructive sends it)")

// createSegment is a path's last segment that says its form creates.
var createSegment = map[string]bool{"new": true, "create": true, "add": true}

// creations limits how many records a scan makes through one endpoint.
// Every injection request to a form or API that creates something makes a
// record: a scan of Ghost left 929 collections, of Gitea 658 issues and
// pull requests, and of Mealie, whose records relate to one another (each
// shopping list gets every label), a database that grew by the product,
// and an app at full CPU. A request other than GET or HEAD whose answer is
// 201 Created, or carries an ID the endpoint hasn't answered with before,
// made one; once an endpoint (its method and path, with IDs in the path
// generalized) has made the budget's worth, its requests other than GET
// and HEAD aren't sent. A file uploaded (multipart, answered 2xx) made one
// too.
type creations struct {
	mu      sync.Mutex
	limit   int
	made    map[string]int
	seenIDs map[string]map[string]bool
	full    map[string]bool
	held    int
}

// pathID is a path segment that is an ID: a number, a UUID, or a long hex
// or base64-ish token.
var pathID = regexp.MustCompile(`^(?:\d+|[0-9a-fA-F-]{32,36}|[0-9a-fA-F]{16,}|[A-Za-z0-9_-]{22,})$`)

// responseID is a JSON answer's first "id" (or "slug", "uuid").
var responseID = regexp.MustCompile(`"(?:id|uuid|slug)"\s*:\s*"?([A-Za-z0-9_.:-]{1,80})`)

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
func (b *creations) allows(method, path string) bool {
	if b == nil || b.limit <= 0 || !writes(method) {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.full[endpointKey(method, path)] {
		b.held++
		return false
	}
	return true
}

// record counts a response that made a record.
func (b *creations) record(method, path string, ex *Exchange) {
	if b == nil || b.limit <= 0 || !writes(method) || ex == nil || ex.Response.StatusCode < 200 || ex.Response.StatusCode >= 400 {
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
		id := ""
		for _, s := range strings.Split(loc.Path, "/") {
			if pathID.MatchString(s) {
				id = s
			}
		}
		if id == "" {
			to, from := strings.TrimSuffix(loc.Path, "/"), strings.TrimSuffix(ex.Request.URL.Path, "/")
			if to == from {
				return // the form again (an error), not a record
			}
			segs := strings.Split(from, "/")
			if createSegment[strings.ToLower(segs[len(segs)-1])] {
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
