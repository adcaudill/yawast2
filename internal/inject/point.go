// Package inject models the places a scanner can place attacker-controlled
// input (injection points) and builds mutated requests for them.
//
// Discovery checks find points (query strings, forms, headers, cookies) and
// publish them to the knowledge base; active checks consume points and send
// payloads through Point.Build. Keeping this separate from individual checks
// means every injection technique (SQLi, XSS, command injection, ...)
// automatically covers every point type the scanner learns to discover.
package inject

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/fieldrule"
	"github.com/adcaudill/yawast2/internal/formintent"
	"github.com/adcaudill/yawast2/internal/httpx"
)

// Location is where in a request a point lives.
type Location string

const (
	LocQuery     Location = "query"
	LocForm      Location = "body-form" // application/x-www-form-urlencoded
	LocHeader    Location = "header"
	LocCookie    Location = "cookie"
	LocJSON      Location = "body-json"      // a field of a JSON body, named by its path
	LocPath      Location = "path"           // a segment of the URL path (Point.Segment)
	LocMultipart Location = "body-multipart" // a field of a multipart/form-data body
	LocXML       Location = "body-xml"       // the text of an XML element, named by its path
	// The name of a query parameter or form field, where a page puts what
	// the user typed in the name: Name and Value are the name as sent, and
	// the parameter's value goes along unchanged.
	LocQueryName Location = "query-name"
	LocFormName  Location = "body-form-name"
)

// Mode controls how a payload is combined with the original value.
type Mode int

const (
	Replace Mode = iota // value = payload
	Append              // value = original + payload
)

// Point is a single injectable parameter in a specific request shape.
type Point struct {
	Method   string
	URL      *url.URL // includes the original query string
	Location Location
	Name     string
	Value    string // original/default value
	// Others are other values the site's own links give a query parameter:
	// a page may handle some on a branch where the parameter goes nowhere
	// (Dolibarr's viewstatut=-3, where 0, 2, and 3 go into the SQL).
	Others []string
	// Body holds the original form fields for LocForm points; the targeted
	// field is replaced and the rest are sent unchanged.
	Body url.Values
	// Source describes how the point was discovered (for evidence/debugging).
	Source string
	// JSON is the original JSON body, sent with every request to the point
	// (LocJSON points replace the field at JSONPath in it).
	JSON     []byte
	JSONPath []any // object keys (string) and array indexes (int)
	// Header holds request headers the point's requests carry (captured from
	// a browser: an API's Accept, Authorization, or X- headers).
	Header http.Header
	// Context describes what sending the request does, for Hazard: a
	// form's submit buttons and labels, or an API operation's name and
	// summary. Confirms says the page asks for confirmation before sending
	// it.
	Context  []string
	Confirms bool
	// ReadOnly marks a request known to be free of side effects whatever its
	// method: a GraphQL query, which is sent by POST.
	ReadOnly bool
	// Segment is the index of a LocPath point's segment in the URL's path,
	// split on "/" (so 1 is the first segment).
	Segment int
	// Tail says a LocPath point is the path's end after a script
	// (PATH_INFO): slashes in a value are sent as written, as servers
	// refuse encoded ones (Apache's AllowEncodedSlashes) and PATH_INFO
	// takes them.
	Tail bool
	// Multipart says Body is sent as multipart/form-data (LocMultipart
	// points, and other points of such a request), with a small text file
	// for each of Files, the form's file inputs.
	Multipart bool
	Files     []string
	// XML is the original XML body; LocXML points replace the bytes at
	// XMLSpan (an element's text). XMLType is its content type.
	XML     []byte
	XMLSpan [2]int
	XMLType string
	// Encode turns the JSON body (with the payload in it) into the bytes
	// sent: a gRPC message, framed. Its Content-Type is in Header.
	Encode func(json []byte) ([]byte, error)
	// Decode turns the response into text the checks read (a gRPC reply:
	// its status, message, and the reply as JSON).
	Decode httpx.Decoder
	// HTTP2 sends the request over HTTP/2, in the clear too (gRPC).
	HTTP2 bool
	// Operation names the RPC operation (an MCP tool, a gRPC or JSON-RPC
	// method) of a point that may write: its calls count against the
	// operation's own budget of records (httpx.WithOperation).
	Operation string
	// Generated are the form's fields the page fills with a code of its own
	// making (a customer's next number): each request gets another, since
	// one used is refused, and the payload with it.
	Generated []string
	// Filled are the form's fields that the page showed empty, and that
	// have a value of the scan's (Incomplete).
	Filled []string
	// Restore holds an edit form's values as the page gave them (a
	// profile, the account's settings): sent again after each payload, so
	// the record is put back, and a payload stored in a setting the site
	// reads on every page (OpenProject's language, "en')") doesn't break
	// the account for the rest of the scan.
	Restore url.Values
	// Seen is when the page's form was read, which moves the time in its
	// Stamped fields on.
	Seen time.Time
	// SavesMany says the point's form saves many records each time it's sent
	// (formintent.SavesMany).
	SavesMany bool
	// Intent is what the point's form is for (formintent.Classify): its
	// requests carry it, for the creation budget.
	Intent formintent.Intent
	// Rule is what the page, or the API's description, says the parameter
	// takes.
	Rule fieldrule.Rule
	// Escaped says the application URL-decodes the cookie's value: payloads
	// are sent percent-encoded, since a space, quote, or semicolon as it is
	// ends the value for many servers (Tomcat).
	Escaped bool
	// Field is the form field whose value the parameter carries, when a
	// script sends it (facts.ClientForm).
	Field string
}

// Key uniquely identifies the point for de-duplication. It ignores values,
// so the same parameter discovered on multiple pages collapses to one point,
// except on the screens the query picks (OpenEMR's
// controller.php?document&view and ?document&list, Dolibarr's
// card.php?action=create), each a page of its own.
func (p Point) Key() string {
	path := p.URL.Path
	if p.Location == LocPath { // /item/1 and /item/2 are one point: /item/{}
		if segs := strings.Split(p.URL.EscapedPath(), "/"); p.Segment > 0 && p.Segment < len(segs) {
			segs[p.Segment] = "{}"
			path = strings.Join(segs, "/")
		}
	}
	return strings.Join([]string{
		strings.ToUpper(p.Method),
		p.URL.Scheme + "://" + p.URL.Host + path + Screen(p.URL.RawQuery, p.Name),
		string(p.Location),
		indexedName.ReplaceAllString(p.Name, "[]"),
	}, "|")
}

// bareWord is a query's key that names a screen; numbers and long tokens
// (?1700000000, a cache's version) don't.
var bareWord = regexp.MustCompile(`^[A-Za-z][A-Za-z_-]{1,30}$`)

// screenParam names a parameter that picks what a page does, where its value
// is a word: card.php?action=create is another page than card.php, with a
// form of its own.
var (
	screenParam = regexp.MustCompile(`(?i)^(?:action|act|do|op|mode|cmd|task|func|method|module|view|tab|route|page|section|controller|option)$`)
	screenWord  = regexp.MustCompile(`^[A-Za-z][\w-]{1,30}$`)
)

// Screen is the part of a query that picks one of a path's pages, as a front
// controller does: its words without a value, then its parameters that name
// an action or a page, in order; without name, the parameter under test.
func Screen(rawQuery, name string) string {
	var bare, picks []string
	for _, kv := range strings.Split(rawQuery, "&") {
		k, v, valued := strings.Cut(kv, "=")
		switch {
		case k == name:
		case !valued && bareWord.MatchString(k):
			bare = append(bare, k)
		case screenParam.MatchString(k) && screenWord.MatchString(v):
			picks = append(picks, strings.ToLower(k)+"="+v)
		}
	}
	if len(bare)+len(picks) == 0 {
		return ""
	}
	slices.Sort(picks)
	return "?" + strings.Join(append(bare, slices.Compact(picks)...), "&")
}

// withValue is a query with name's value replaced, and all else as it was:
// some applications read it by position, or tell ?view from ?view= (OpenEMR's
// controller.php?document&view&patient_id=1).
func withValue(rawQuery, name, val string) string {
	pair := url.QueryEscape(name) + "=" + url.QueryEscape(val)
	var out []string
	set := false
	for _, kv := range strings.Split(rawQuery, "&") {
		if kv == "" {
			continue
		}
		k, _, _ := strings.Cut(kv, "=")
		if dec, err := url.QueryUnescape(k); err != nil || dec != name {
			out = append(out, kv)
			continue
		}
		if !set {
			out = append(out, pair)
			set = true
		}
	}
	if !set {
		out = append(out, pair)
	}
	return strings.Join(out, "&")
}

// maxOthers is the most other values kept of a parameter: more are records
// (IDs), not choices the page tells apart.
const maxOthers = 12

// AlsoSeen adds the values q has for the same parameter to Others.
func (p *Point) AlsoSeen(q Point) {
	if p.Location != LocQuery {
		return
	}
	for _, v := range append([]string{q.Value}, q.Others...) {
		if len(p.Others) <= maxOthers && v != p.Value && choice.MatchString(v) && !slices.Contains(p.Others, v) {
			p.Others = append(p.Others, v)
		}
	}
}

// Choices are the parameter's other values, at most n, or none where there
// are so many that they name records.
func (p Point) Choices(n int) []string {
	if len(p.Others) > maxOthers {
		return nil
	}
	return p.Others[:min(n, len(p.Others))]
}

// choice is a value that may pick what a page does: a number, or a word.
var choice = regexp.MustCompile(`^-?\w{1,24}$`)

// indexedName is an array field's index: menu-item-title[12] and
// menu-item-title[13] (WordPress's menu editor, one per item) are one
// field, repeated, and one point.
var indexedName = regexp.MustCompile(`\[\d+\]`)

// Idempotent reports whether sending payloads to this point should be free of
// side effects according to HTTP semantics (or because the point is marked
// read-only). Non-idempotent points (POST form
// submissions, for example) may create or modify data on the target, so the
// engine only allows injecting into them at the "intrusive" level.
func (p Point) Idempotent() bool {
	if p.ReadOnly {
		return true
	}
	switch strings.ToUpper(p.Method) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return false
}

// ErrUnsendable is returned for a payload the point can't carry: a line
// break in a header or a cookie.
var ErrUnsendable = errors.New("inject: a header can't carry a line break")

// context returns ctx for a request to the point, however it's built: which
// input it tests, what its form is for, and, for an edit form, how to put
// its record back.
func (p Point) context(ctx context.Context) context.Context {
	ctx = httpx.WithPoint(ctx, string(p.Location)+":"+p.Name)
	if p.Restore != nil && len(p.Body) > 0 { // a header's test sends the form too
		ctx = httpx.WithRestore(ctx, p.restoreRequest)
	}
	if p.Intent != formintent.Unknown {
		ctx = httpx.WithFormIntent(ctx, string(p.Intent))
	}
	return ctx
}

// fromPage gives a request that writes the headers a browser sends with it:
// applications refuse a form from another site by them, and one without them
// too (Dolibarr with a page that says 200, Django over HTTPS), and nothing
// sent would reach the input, or put its record back.
func (p Point) fromPage(req *http.Request) {
	page := p.page()
	if req.Header.Get("Referer") == "" {
		req.Header.Set("Referer", page.String())
	}
	if req.Header.Get("Origin") == "" {
		req.Header.Set("Origin", page.Scheme+"://"+page.Host)
	}
}

// Build creates a request with payload placed at this point.
func (p Point) Build(ctx context.Context, payload string, mode Mode) (*http.Request, error) {
	ctx = p.context(ctx)
	val := payload
	if mode == Append {
		val = p.Value + payload
	}
	ctx = httpx.WithEditValue(ctx, val, val == p.Value)
	if p.Decode != nil {
		ctx = httpx.WithDecoder(ctx, p.Decode)
	}
	if p.HTTP2 {
		ctx = httpx.HTTP2(ctx)
	}
	if p.Operation != "" {
		ctx = httpx.WithOperation(ctx, p.Operation)
	}
	u := *p.URL
	method := strings.ToUpper(p.Method)
	if method == "" {
		method = http.MethodGet
	}

	switch p.Location {
	case LocQuery:
		u.RawQuery = withValue(u.RawQuery, p.Name, val)
	case LocQueryName:
		u.RawQuery = renamed(u.Query(), p.Name, val).Encode()
	case LocPath:
		segs := strings.Split(u.EscapedPath(), "/")
		if p.Segment <= 0 || p.Segment >= len(segs) {
			return nil, fmt.Errorf("inject: no path segment %d in %s", p.Segment, u.Path)
		}
		segs[p.Segment] = url.PathEscape(val)
		if p.Tail {
			segs[p.Segment] = strings.ReplaceAll(segs[p.Segment], "%2F", "/")
		}
		raw := strings.Join(segs, "/")
		dec, err := url.PathUnescape(raw)
		if err != nil {
			return nil, err
		}
		u.Path, u.RawPath = dec, raw
	case LocForm, LocFormName, LocJSON, LocMultipart, LocXML, LocHeader, LocCookie:
	default:
		return nil, fmt.Errorf("inject: unsupported location %q", p.Location)
	}

	body, contentType, err := p.body(val)
	if err != nil {
		return nil, err
	}
	if p.Encode != nil && contentType != "" {
		b, err := p.Encode([]byte(body))
		if err != nil {
			return nil, ErrUnsendable // the payload doesn't fit the field (a number)
		}
		body = string(b)
	}
	var rdr io.Reader
	if contentType != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rdr)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, vs := range p.Header {
		req.Header[http.CanonicalHeaderKey(k)] = append([]string(nil), vs...)
	}
	if method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions && !p.ReadOnly {
		p.fromPage(req)
	}

	// Go sends no header with a line break or a NUL in it ("invalid header
	// field value"): not a request a check can make, nor one that failed
	// (81 a scan, counted against the target's health).
	if (p.Location == LocHeader || (p.Location == LocCookie && !p.Escaped)) && strings.ContainsAny(val, "\r\n\x00") {
		return nil, ErrUnsendable
	}
	switch p.Location {
	case LocHeader:
		req.Header.Set(p.Name, val)
	case LocCookie:
		// Written as is: http.Cookie would quote or drop the spaces and
		// quotes payloads hold, as browsers don't. Other cookies (the
		// session's) are merged in by the client.
		if p.Escaped {
			val = PercentEncode(val)
		}
		c := p.Name + "=" + val
		if prev := req.Header.Get("Cookie"); prev != "" {
			c = prev + "; " + c
		}
		req.Header.Set("Cookie", c)
	}
	return req, nil
}

// body returns the request body and its type: the targeted field set to val
// for body points, and the request's body unchanged for other points.
// url.Values.Encode sorts keys, keeping requests deterministic.
func (p Point) body(val string) (string, string, error) {
	switch {
	case p.Location == LocJSON:
		b, err := replaceJSON(p.JSON, p.JSONPath, val)
		return string(b), "application/json", err
	case p.Location == LocXML:
		b, err := replaceXML(p.XML, p.XMLSpan, val)
		return string(b), p.xmlType(), err
	case p.Location == LocMultipart:
		b := p.renewed()
		b.Set(p.Name, val)
		return multipartBody(b, p.Files)
	case p.Location == LocForm:
		b := p.renewed()
		b.Set(p.Name, val)
		return b.Encode(), "application/x-www-form-urlencoded", nil
	case p.Location == LocFormName:
		return renamed(p.Body, p.Name, val).Encode(), "application/x-www-form-urlencoded", nil
	case len(p.JSON) > 0:
		return string(p.JSON), "application/json", nil
	case len(p.XML) > 0:
		return string(p.XML), p.xmlType(), nil
	case p.Multipart:
		return multipartBody(p.restamped(p.Body), p.Files)
	case len(p.Body) > 0:
		return p.restamped(p.Body).Encode(), "application/x-www-form-urlencoded", nil
	}
	return "", "", nil
}

// Incomplete is the point with the form's other fields as empty as the page
// showed them, which most forms refuse and show again with what was entered;
// false when there are none, or the form edits a record.
func (p Point) Incomplete() (Point, bool) {
	if p.Restore != nil || (p.Location != LocForm && p.Location != LocMultipart) {
		return p, false
	}
	body := cloneValues(p.Body)
	emptied := false
	for _, k := range p.Filled {
		if k != p.Name && body.Get(k) != "" {
			body.Set(k, "")
			emptied = true
		}
	}
	p.Body, p.Generated = body, nil
	return p, emptied
}

// renewed is a copy of the form's fields, each Generated one with a code
// not used before.
func (p Point) renewed() url.Values {
	b := p.restamped(p.Body)
	for _, k := range p.Generated {
		if k != p.Name {
			b.Set(k, anotherCode(b.Get(k)))
		}
	}
	return b
}

// stampField is a hidden field that says when the page was made, and
// stampValue its value, in seconds. A site refuses to save a record that was
// changed after that (NetBox's _init_time), as each test's edit does.
var (
	stampField = regexp.MustCompile(`(?i)^_?(?:init|form|render(?:ed)?|load(?:ed)?|page|open(?:ed)?)_?(?:time|at|stamp|timestamp)$|^_?(?:timestamp|ts)$`)
	stampValue = regexp.MustCompile(`^1\d{9}(\.\d+)?$`)
)

// restamped is a copy of a form's values with the time its page was made
// moved on by the time since, as if the page had just been opened.
func (p Point) restamped(v url.Values) url.Values {
	out := cloneValues(v)
	for k := range out {
		m := stampValue.FindStringSubmatch(out.Get(k))
		if m == nil || k == p.Name || !stampField.MatchString(k) {
			continue
		}
		at := float64(time.Now().UnixMicro()) / 1e6
		if was, err := strconv.ParseFloat(out.Get(k), 64); err == nil && !p.Seen.IsZero() {
			// By the site's own clock, and a little more: the form was read
			// some time after it was made.
			at = was + time.Since(p.Seen).Seconds() + 5
		}
		out.Set(k, strconv.FormatFloat(at, 'f', max(0, len(m[1])-1), 64))
	}
	return out
}

// restoreRequest sends the edit form's own values again.
func (p Point) restoreRequest(ctx context.Context) (*http.Request, error) {
	own := p.restamped(p.Restore)
	body, ctype := own.Encode(), "application/x-www-form-urlencoded"
	if p.Multipart {
		var err error
		if body, ctype, err = multipartBody(own, p.Files); err != nil { // its files, none chosen
			return nil, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, strings.ToUpper(p.Method), p.URL.String(), strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	p.copyHeaders(req)
	req.Header.Set("Content-Type", ctype)
	p.fromPage(req)
	return req, nil
}

// Baseline builds the request with the original value, for differential
// comparison against payload responses.
func (p Point) Baseline(ctx context.Context) (*http.Request, error) {
	return p.Build(ctx, p.Value, Replace)
}

// page is the address of the page the point was found on, as Source names
// it (form@http://...), or its own where that's not a page of the same site.
func (p Point) page() *url.URL {
	if _, at, ok := strings.Cut(p.Source, "@"); ok {
		if u, err := url.Parse(at); err == nil && u.Scheme == p.URL.Scheme && u.Host == p.URL.Host {
			c := *u
			c.User, c.Fragment, c.RawFragment = nil, "", ""
			return &c
		}
	}
	c := *p.URL
	c.User, c.Fragment, c.RawFragment = nil, "", ""
	return &c
}

// PercentEncode writes v as encodeURIComponent does: a space as %20.
func PercentEncode(v string) string { return strings.ReplaceAll(url.QueryEscape(v), "+", "%20") }

// renamed is v with the parameter named from called to instead.
func renamed(v url.Values, from, to string) url.Values {
	out := cloneValues(v)
	vals := out[from]
	delete(out, from)
	out[to] = append(out[to], vals...)
	return out
}

func cloneValues(v url.Values) url.Values {
	out := make(url.Values, len(v))
	for k, vs := range v {
		out[k] = append([]string(nil), vs...)
	}
	return out
}
