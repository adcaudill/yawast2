// Package jsonrpc is a client for JSON-RPC services over HTTP (2.0, and 1.0
// where a server answers that way), for testing them: it recognizes a
// server, learns its methods (OpenRPC's rpc.discover, system.listMethods,
// and requests captured from the site's pages), classifies them by what
// calling them may do, and makes their parameters injection points.
package jsonrpc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/apisample"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
)

// Doer sends requests: *httpx.Client.
type Doer interface {
	Do(*http.Request) (*httpx.Exchange, error)
}

// ErrNotJSONRPC says the URL doesn't answer as a JSON-RPC server.
var ErrNotJSONRPC = errors.New("jsonrpc: not a JSON-RPC server")

// Error is a JSON-RPC error.
type Error struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// Reply is a server's answer to a call.
type Reply struct {
	Result   json.RawMessage
	Error    *Error
	Exchange *httpx.Exchange
	// V2 says the reply said "jsonrpc": "2.0".
	V2 bool
}

// Text is the error's message and data, for matching.
func (r *Reply) Text() string {
	if r == nil || r.Error == nil {
		return ""
	}
	return r.Error.Message + "\n" + string(r.Error.Data)
}

// Client calls one JSON-RPC endpoint.
type Client struct {
	http Doer
	URL  *url.URL
	// V1 sends JSON-RPC 1.0 (no "jsonrpc" member).
	V1 bool
	// Header is sent with every call; Context wraps each call's context.
	Header  http.Header
	Context func(context.Context) context.Context
}

// New returns a client for the endpoint at u.
func New(d Doer, u *url.URL) *Client { return &Client{http: d, URL: u} }

// Clone is the client, sending other headers and context.
func (c *Client) Clone(header http.Header, wrap func(context.Context) context.Context) *Client {
	return &Client{http: c.http, URL: c.URL, V1: c.V1, Header: header, Context: wrap}
}

// Body is a call's JSON.
func (c *Client) Body(method string, params any, id any) []byte {
	msg := map[string]any{"method": method, "id": id}
	if !c.V1 {
		msg["jsonrpc"] = "2.0"
	}
	if params != nil {
		msg["params"] = params
	} else if c.V1 {
		msg["params"] = []any{}
	}
	b, _ := json.Marshal(msg)
	return b
}

// Headers are a call's headers.
func (c *Client) Headers() http.Header {
	h := http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json"}}
	for k, vs := range c.Header {
		h[k] = append([]string(nil), vs...)
	}
	return h
}

// Post sends a body and parses the reply.
func (c *Client) Post(ctx context.Context, body []byte) (*Reply, error) {
	if c.Context != nil {
		ctx = c.Context(ctx)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header = c.Headers()
	ex, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	r, ok := Parse(ex.Body)
	if !ok {
		return &Reply{Exchange: ex}, ErrNotJSONRPC
	}
	r.Exchange = ex
	return r, nil
}

// Call calls a method.
func (c *Client) Call(ctx context.Context, method string, params any) (*Reply, error) {
	return c.Post(ctx, c.Body(method, params, 1))
}

// Parse reads a reply: an object with "result" or "error", and an "id";
// for a batch, its first element.
func Parse(body []byte) (*Reply, bool) {
	t := bytes.TrimSpace(body)
	if len(t) > 0 && t[0] == '[' {
		var batch []json.RawMessage
		if json.Unmarshal(t, &batch) != nil || len(batch) == 0 {
			return nil, false
		}
		t = batch[0]
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(t, &m) != nil {
		return nil, false
	}
	_, hasID := m["id"]
	res, hasResult := m["result"]
	errRaw, hasError := m["error"]
	if !hasID || (!hasResult && !hasError) {
		return nil, false
	}
	r := &Reply{V2: string(m["jsonrpc"]) == `"2.0"`}
	if hasError && string(errRaw) != "null" {
		var e Error
		if json.Unmarshal(errRaw, &e) != nil {
			var s string
			if json.Unmarshal(errRaw, &s) != nil {
				return nil, false
			}
			e = Error{Message: s} // JSON-RPC 1.0 servers send a string
		}
		r.Error = &e
	} else if hasResult {
		r.Result = res
	}
	return r, true
}

// notFound matches "method not found" errors (-32601, and servers' own
// wording).
var notFound = regexp.MustCompile(`(?i)method[^.]{0,40}(not found|does not exist|not exist|unknown|not supported|not available|not enabled|is not defined)|no such method|unknown method|not implemented`)

// NotFound reports a reply that says the method doesn't exist.
func (r *Reply) NotFound() bool {
	return r != nil && r.Error != nil && (r.Error.Code == -32601 || notFound.MatchString(r.Error.Message))
}

// authRefusal matches errors that refuse the caller.
var authRefusal = regexp.MustCompile(`(?i)unauthori[sz]ed|unauthenticated|not authenticated|authentication (required|failed)|not logged in|login required|permission denied|forbidden|access denied|invalid (api[ _-]?)?(key|token)|missing (api[ _-]?)?(key|token)|session (expired|required)`)

// Refused reports a reply that refuses the caller: an HTTP 401 or 403, or
// an error that says so.
func (r *Reply) Refused() bool {
	if r == nil {
		return false
	}
	if r.Exchange != nil && (r.Exchange.Response.StatusCode == http.StatusUnauthorized || r.Exchange.Response.StatusCode == http.StatusForbidden) {
		return true
	}
	return r.Error != nil && authRefusal.MatchString(r.Error.Message)
}

// Ran reports a reply that shows the method ran: a result, or an error
// about the call itself (its parameters, what it found), not the caller or
// the method's existence.
func (r *Reply) Ran() bool {
	return r != nil && !r.Refused() && !r.NotFound() && (r.Result != nil || r.Error != nil)
}

// probeMethod is a method no server has.
const probeMethod = "yawast.no_such_method"

// Probe reports whether u serves JSON-RPC: a call of a method that doesn't
// exist, answered with a JSON-RPC error (2.0, then 1.0).
func Probe(ctx context.Context, d Doer, u *url.URL) (*Client, *Reply, error) {
	for _, v1 := range []bool{false, true} {
		c := &Client{http: d, URL: u, V1: v1}
		r, err := c.Call(ctx, probeMethod, nil)
		if err == nil && (r.Error != nil || r.Result != nil) {
			c.V1 = !r.V2 && v1
			return c, r, nil
		}
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if err != nil && !errors.Is(err, ErrNotJSONRPC) {
			return nil, nil, err
		}
	}
	return nil, nil, ErrNotJSONRPC
}

// Param is one of a method's parameters.
type Param struct {
	Name   string
	Schema map[string]any
	// Value is a value the site itself sent (a captured call).
	Value any
}

// Method is a method the server offers.
type Method struct {
	Name        string
	Description string
	Params      []Param
	// ByName sends the parameters as an object, else as an array.
	ByName bool
	// Known says the parameters are known (OpenRPC, or a captured call).
	Known bool
	// Captured is a call the site's own page made.
	Captured bool
}

// Safety is what calling a method may do.
type Safety int

// Safeties, from safest.
const (
	ReadOnly Safety = iota
	Write
	Destructive
)

func (s Safety) String() string {
	return [...]string{"read-only", "write", "destructive"}[s]
}

// Verb is the part of a method's name that says what it does, past its
// namespace: eth_getBalance's getBalance, aria2.addUri's addUri,
// system.listMethods's listMethods.
func Verb(name string) string {
	if i := strings.LastIndexAny(name, "./"); i >= 0 {
		return name[i+1:]
	}
	if i := strings.Index(name, "_"); i > 0 && i < len(name)-1 {
		return name[i+1:]
	}
	return name
}

// Classify says what calling a method may do, by its verb: a delete verb is
// destructive; a write verb, or none, a write; a read verb (get, list,
// search, ...) with neither, read-only.
func Classify(name string) Safety {
	destructive, write, read := apisample.Verbs(Verb(name))
	switch {
	case destructive:
		return Destructive
	case write || !read:
		return Write
	}
	return ReadOnly
}

// Discovery is what a server said of its methods.
type Discovery struct {
	Source  string // rpc.discover, openrpc.json, system.listMethods
	Methods []Method
	Reply   *Reply
	Doc     *httpx.Exchange // openrpc.json's
}

// openRPC is the part of an OpenRPC document yawast reads.
type openRPC struct {
	OpenRPC string `json:"openrpc"`
	Methods []struct {
		Name           string `json:"name"`
		Summary        string `json:"summary"`
		Description    string `json:"description"`
		ParamStructure string `json:"paramStructure"`
		Params         []struct {
			Name     string         `json:"name"`
			Required bool           `json:"required"`
			Schema   map[string]any `json:"schema"`
		} `json:"params"`
	} `json:"methods"`
}

func methodsOf(doc openRPC) []Method {
	var out []Method
	for _, m := range doc.Methods {
		if m.Name == "" {
			continue
		}
		mm := Method{Name: m.Name, Description: strings.TrimSpace(m.Summary + " " + m.Description), Known: true,
			ByName: m.ParamStructure == "by-name"}
		for _, p := range m.Params {
			mm.Params = append(mm.Params, Param{Name: p.Name, Schema: p.Schema})
		}
		out = append(out, mm)
	}
	return out
}

// Discover asks the server for its methods: OpenRPC's rpc.discover, an
// openrpc.json beside the endpoint, then system.listMethods (names only).
func (c *Client) Discover(ctx context.Context) *Discovery {
	if r, err := c.Call(ctx, "rpc.discover", nil); err == nil && r.Result != nil {
		var doc openRPC
		if json.Unmarshal(r.Result, &doc) == nil && len(doc.Methods) > 0 {
			return &Discovery{Source: "rpc.discover", Methods: methodsOf(doc), Reply: r}
		}
	}
	for _, p := range []string{"openrpc.json", "/openrpc.json"} {
		ref, _ := url.Parse(p)
		u := c.URL.ResolveReference(ref)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			continue
		}
		if c.Context != nil {
			req = req.WithContext(c.Context(ctx))
		}
		ex, err := c.http.Do(req)
		if err != nil || ex.Response.StatusCode != http.StatusOK {
			continue
		}
		var doc openRPC
		if json.Unmarshal(ex.Body, &doc) == nil && doc.OpenRPC != "" && len(doc.Methods) > 0 {
			return &Discovery{Source: "openrpc.json", Methods: methodsOf(doc), Doc: ex}
		}
	}
	if r, err := c.Call(ctx, "system.listMethods", nil); err == nil && r.Result != nil {
		var names []string
		if json.Unmarshal(r.Result, &names) == nil && len(names) > 0 {
			d := &Discovery{Source: "system.listMethods", Reply: r}
			for _, n := range names {
				d.Methods = append(d.Methods, Method{Name: n})
			}
			return d
		}
	}
	return nil
}

// FromBody reads a captured call: a JSON-RPC request (or a batch's first),
// its method and parameters.
func FromBody(body string) (Method, bool) {
	t := strings.TrimSpace(body)
	if strings.HasPrefix(t, "[") {
		var batch []json.RawMessage
		if json.Unmarshal([]byte(t), &batch) != nil || len(batch) == 0 {
			return Method{}, false
		}
		t = string(batch[0])
	}
	var m struct {
		JSONRPC string          `json:"jsonrpc"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
		ID      json.RawMessage `json:"id"`
	}
	if json.Unmarshal([]byte(t), &m) != nil || m.Method == "" || (m.JSONRPC != "2.0" && m.ID == nil) {
		return Method{}, false
	}
	mm := Method{Name: m.Method, Known: true, Captured: true}
	var obj map[string]any
	var arr []any
	switch {
	case json.Unmarshal(m.Params, &obj) == nil:
		mm.ByName = true
		names := make([]string, 0, len(obj))
		for k := range obj {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			mm.Params = append(mm.Params, Param{Name: k, Value: obj[k]})
		}
	case json.Unmarshal(m.Params, &arr) == nil:
		for i, v := range arr {
			mm.Params = append(mm.Params, Param{Name: fmt.Sprint(i), Value: v})
		}
	}
	return mm, true
}

// Looks reports a captured body that is a JSON-RPC call.
func Looks(body string) bool {
	_, ok := FromBody(body)
	return ok
}

// sample is a parameter's value: what the site sent, else its schema's
// default, example, or enum, else what its type and name suggest.
func sample(p Param) any {
	if p.Value != nil {
		return p.Value
	}
	s := p.Schema
	for _, k := range []string{"default", "example", "const"} {
		if v, ok := s[k]; ok && v != nil {
			return v
		}
	}
	if ex, ok := s["examples"].([]any); ok && len(ex) > 0 {
		return ex[0]
	}
	if en, ok := s["enum"].([]any); ok && len(en) > 0 {
		return en[0]
	}
	switch s["type"] {
	case "integer", "number":
		return 1
	case "boolean":
		return true
	case "object":
		return map[string]any{}
	case "array":
		return []any{}
	}
	f, _ := s["format"].(string)
	return apisample.String(p.Name, f)
}

// Params are a call's parameters, from samples: an object or an array.
func (m Method) Sample() any {
	if m.ByName {
		obj := map[string]any{}
		for _, p := range m.Params {
			obj[p.Name] = sample(p)
		}
		return obj
	}
	arr := make([]any, 0, len(m.Params))
	for _, p := range m.Params {
		arr = append(arr, sample(p))
	}
	return arr
}

// Points makes a method's text parameters injection points: a call with the
// payload in one, the others at their samples. A read-only method's points
// are read-only (tested at every level); others are tested at the intrusive
// level, through the safety filter; destructive ones get none unless
// destructive.
func Points(c *Client, m Method, source string, destructive bool) []inject.Point {
	safety := Classify(m.Name)
	if (safety == Destructive && !destructive) || !m.Known || len(m.Params) == 0 {
		return nil
	}
	body := c.Body(m.Name, m.Sample(), 1)
	var out []inject.Point
	for _, p := range inject.FromRequest("POST", c.URL, "application/json", string(body), nil, source) {
		if p.Location != inject.LocJSON || len(p.JSONPath) != 2 || p.JSONPath[0] != "params" {
			continue
		}
		if _, isText := p.JSONPath[1].(string); !isText && m.ByName {
			continue
		}
		var v any
		_ = json.Unmarshal(p.JSON, &v)
		if _, ok := lookup(v, p.JSONPath).(string); !ok {
			continue
		}
		p.Name = m.Name + "." + fmt.Sprint(p.JSONPath[1])
		if !m.ByName {
			if i, ok := p.JSONPath[1].(int); ok && i < len(m.Params) && m.Params[i].Name != fmt.Sprint(i) {
				p.Name = m.Name + "." + m.Params[i].Name
			}
		}
		p.Header = c.Headers()
		p.ReadOnly = safety == ReadOnly
		if safety != ReadOnly {
			p.Operation = "method " + m.Name
		}
		p.Context = []string{m.Name, m.Description}
		out = append(out, p)
	}
	return out
}

func lookup(v any, path []any) any {
	for _, step := range path {
		switch k := step.(type) {
		case string:
			m, ok := v.(map[string]any)
			if !ok {
				return nil
			}
			v = m[k]
		case int:
			l, ok := v.([]any)
			if !ok || k >= len(l) {
				return nil
			}
			v = l[k]
		}
	}
	return v
}
