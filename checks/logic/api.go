package logic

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

	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/fieldrule"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/storing"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// apiRequest is a JSON request whose fields have limits.
type apiRequest struct {
	pts    []inject.Point
	limits []limit
	at     map[string]inject.Point // each limit's field's point
	good   map[string]string
}

// api tests JSON requests: those an API's description gives, and those a
// form's script sends.
func (r *run) api(ctx context.Context, client []facts.ClientForm) {
	var reqs []*apiRequest
	byKey := map[string]*apiRequest{}
	take := func(p inject.Point, source string, extra []facts.ClientLimit) {
		if p.Location != inject.LocJSON || p.Encode != nil || p.Operation != "" || p.ReadOnly || !r.env.AllowsPoint(p) ||
			!strings.EqualFold(p.URL.Host, r.env.Target.Host) || p.Hazard().Found() || leaves(p) {
			return
		}
		k := p.Method + " " + p.URL.String()
		q := byKey[k]
		if q == nil {
			q = &apiRequest{at: map[string]inject.Point{}, good: map[string]string{}}
			byKey[k] = q
			reqs = append(reqs, q)
		} else if !bytes.Equal(q.pts[0].JSON, p.JSON) {
			return // the same request, seen twice
		}
		q.pts = append(q.pts, p)
		q.add(p, source, extra)
	}
	for _, c := range client {
		for _, p := range c.Points {
			take(p, fromHTML, c.Limits)
		}
	}
	for _, p := range facts.InjectionPoints(r.env) {
		take(p, fromAPI, nil)
	}
	for _, q := range reqs {
		if ctx.Err() != nil || r.sent+2 > maxSubmissions {
			return
		}
		if len(q.limits) > 0 {
			q.limits = pick(q.limits)
			r.apiRequest(ctx, q)
		}
	}
}

// leaves reports a request that signs in, registers, or handles
// passwords.
func leaves(p inject.Point) bool {
	f := htmlx.Form{Action: p.URL, Labels: p.Context}
	var doc any
	if json.Unmarshal(p.JSON, &doc) == nil {
		var walk func(any)
		walk = func(v any) {
			switch x := v.(type) {
			case map[string]any:
				for k, e := range x {
					f.Fields = append(f.Fields, htmlx.Field{Name: k})
					walk(e)
				}
			case []any:
				for _, e := range x {
					walk(e)
				}
			}
		}
		walk(doc)
	}
	return storing.LeavesForm(nil, f)
}

// add lists a field's limits.
func (q *apiRequest) add(p inject.Point, source string, extra []facts.ClientLimit) {
	if len(p.JSONPath) == 0 || storing.IDField.MatchString(fmt.Sprint(p.JSONPath[len(p.JSONPath)-1])) {
		return
	}
	if _, inList := p.JSONPath[len(p.JSONPath)-1].(int); inList {
		return
	}
	rule := p.Rule
	good := p.Value
	switch {
	case len(rule.Options) > 0:
		good = rule.Fit(p.Value)
	case rule.Type == "number" || rule.Type == "range":
		good = middle(rule)
	case rule.Type == "" && rule.Limits():
		if good = text(rule); good == "" {
			good = rule.Fit(p.Value)
		}
	}
	n := len(q.limits)
	if rule.Limits() {
		for _, b := range rule.Breaks(good) {
			q.limits = append(q.limits, limit{field: p.Name, Break: b, source: source, good: good})
		}
	}
	for _, l := range extra {
		if l.Field == p.Field && p.Field != "" {
			g := p.Value
			if l.Kind == fieldrule.BelowMin || l.Kind == fieldrule.AboveMax {
				if v := between(extra, l.Field, rule); v != "" {
					g = v
				}
			}
			good = g
			q.limits = append(q.limits, limit{field: p.Name, Break: l.Break, source: fromScript, good: g})
		}
	}
	if len(q.limits) > n {
		q.at[p.Name] = p
		q.good[p.Name] = good
	}
}

// value is v as the body has the field: a number where it's one.
func value(p inject.Point, v string) any {
	var doc any
	dec := json.NewDecoder(bytes.NewReader(p.JSON))
	dec.UseNumber()
	if dec.Decode(&doc) != nil {
		return v
	}
	for _, el := range p.JSONPath {
		switch x := el.(type) {
		case string:
			m, _ := doc.(map[string]any)
			doc = m[x]
		case int:
			l, _ := doc.([]any)
			if x >= len(l) {
				return v
			}
			doc = l[x]
		}
	}
	if _, ok := doc.(json.Number); ok {
		if _, err := strconv.ParseFloat(v, 64); err == nil {
			return json.Number(v)
		}
	}
	return v
}

func (r *run) apiRequest(ctx context.Context, q *apiRequest) {
	p := q.pts[0]
	// Every field within its limits.
	doc := p.JSON
	for name, v := range q.good {
		at := q.at[name]
		if b, err := inject.SetJSON(doc, at.JSONPath, value(at, v)); err == nil {
			doc = b
		}
	}
	var before map[string]any
	edits := p.Method == http.MethodPut || p.Method == http.MethodPatch
	if edits {
		// A record that exists: only one that can be read, and put back.
		if ex := r.getJSON(ctx, p, p.URL); ex == nil || json.Unmarshal(ex.Body, &before) != nil || !covers(before, p.JSON) {
			return
		}
	}
	send := func(field, v string) (*httpx.Exchange, *httpx.Exchange) {
		if !r.spend() {
			return nil, nil
		}
		at := q.at[field]
		at.JSON = doc
		req, err := at.JSONValue(ctx, value(q.at[field], v))
		if err != nil {
			return nil, nil
		}
		ex, err := r.env.HTTP.Do(req)
		if err != nil || ex.Response.StatusCode < 200 || ex.Response.StatusCode >= 300 || refusal(ex.Body) {
			return nil, nil
		}
		return ex, r.readBack(ctx, at, ex)
	}
	first := q.limits[0].field
	ex, back := send(first, q.good[first])
	if ex == nil {
		r.env.Log.Debug("client limits: the API refused values within its limits", "request", p.Method+" "+p.URL.Path)
		return
	}
	control := []*httpx.Exchange{ex, back}
	for _, l := range q.limits {
		if ctx.Err() != nil {
			break
		}
		key := q.at[l.field].JSONPath
		if !returns(control, key, q.good[l.field]) {
			continue // the API doesn't say what it kept
		}
		ex, back := send(l.field, l.Value)
		if ex == nil {
			continue
		}
		how, page := "", ex
		switch {
		case back != nil && returns([]*httpx.Exchange{back}, key, l.Value):
			how, page = "the record, fetched afterwards, holds it", back
		case back == nil && returns([]*httpx.Exchange{ex}, key, l.Value):
			how = "the API's answer returns the record with it"
		default:
			continue
		}
		r.add(finding.Location{URL: p.URL.String(), Method: p.Method, Parameter: l.field, ParameterIn: string(inject.LocJSON)},
			proven{limit: l, how: how, where: page.Request.URL.String(), text: l.Value, ex: ex, page: page})
	}
	if edits {
		r.putBackJSON(ctx, p, before)
	}
}

func (r *run) getJSON(ctx context.Context, p inject.Point, u *url.URL) *httpx.Exchange {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil
	}
	for k, vs := range p.Header {
		req.Header[k] = slices.Clone(vs)
	}
	ex, err := r.env.HTTP.Do(req)
	if err != nil || ex.Response.StatusCode != http.StatusOK || !json.Valid(ex.Body) {
		return nil
	}
	return ex
}

// readBack fetches the record a request made or changed: at its Location,
// at the request's own address (an update), or under it by its id.
func (r *run) readBack(ctx context.Context, p inject.Point, ex *httpx.Exchange) *httpx.Exchange {
	u := *p.URL
	switch loc := ex.Response.Header.Get("Location"); {
	case p.Method == http.MethodPut || p.Method == http.MethodPatch:
	case loc != "":
		l, err := p.URL.Parse(loc)
		if err != nil || !strings.EqualFold(l.Host, p.URL.Host) {
			return nil
		}
		u = *l
	default:
		var doc map[string]any
		dec := json.NewDecoder(bytes.NewReader(ex.Body))
		dec.UseNumber()
		if dec.Decode(&doc) != nil {
			return nil
		}
		if inner, ok := doc["data"].(map[string]any); ok && doc["id"] == nil {
			doc = inner
		}
		if doc["id"] == nil {
			return nil
		}
		u.Path = strings.TrimSuffix(u.Path, "/") + "/" + fmt.Sprint(doc["id"])
		u.RawPath, u.RawQuery = "", ""
	}
	return r.getJSON(ctx, p, &u)
}

// covers reports whether the record read has the body's own fields, so
// that it can be put back.
func covers(rec map[string]any, body []byte) bool {
	var doc map[string]any
	if json.Unmarshal(body, &doc) != nil {
		return false
	}
	for k := range doc {
		if _, ok := rec[k]; !ok {
			return false
		}
	}
	return len(doc) > 0
}

func (r *run) putBackJSON(ctx context.Context, p inject.Point, before map[string]any) {
	var doc map[string]any
	if json.Unmarshal(p.JSON, &doc) != nil {
		return
	}
	for k := range doc {
		doc[k] = before[k]
	}
	b, _ := json.Marshal(doc)
	req, err := http.NewRequestWithContext(ctx, p.Method, p.URL.String(), bytes.NewReader(b))
	if err == nil {
		for k, vs := range p.Header {
			req.Header[k] = slices.Clone(vs)
		}
		req.Header.Set("Content-Type", "application/json")
		var ex *httpx.Exchange
		if ex, err = r.env.HTTP.Do(req); err == nil && ex.Response.StatusCode >= 300 {
			err = fmt.Errorf("status %d", ex.Response.StatusCode)
		}
	}
	if err != nil {
		r.env.Note("a record changed to test its limits may not have been put back: " + p.Method + " " + p.URL.Path + " (" + err.Error() + ")")
	}
}

var refusedKey = regexp.MustCompile(`(?i)^(?:errors?|validation_?errors?|violations|exception)$`)

// refusal reports a body that says the request failed, whatever its
// status.
func refusal(body []byte) bool {
	var doc map[string]any
	if json.Unmarshal(body, &doc) != nil {
		return false
	}
	for k, v := range doc {
		switch x := v.(type) {
		case bool:
			if !x && (strings.EqualFold(k, "success") || strings.EqualFold(k, "ok") || strings.EqualFold(k, "valid")) {
				return true
			}
			if x && refusedKey.MatchString(k) {
				return true
			}
		case string:
			if x != "" && refusedKey.MatchString(k) {
				return true
			}
		case []any:
			if len(x) > 0 && refusedKey.MatchString(k) {
				return true
			}
		case map[string]any:
			if len(x) > 0 && refusedKey.MatchString(k) {
				return true
			}
		}
	}
	return false
}

// returns reports whether an answer holds v in a field of the same name.
func returns(exs []*httpx.Exchange, path []any, v string) bool {
	name := fmt.Sprint(path[len(path)-1])
	for _, ex := range exs {
		if ex == nil {
			continue
		}
		var doc any
		dec := json.NewDecoder(bytes.NewReader(ex.Body))
		dec.UseNumber()
		if dec.Decode(&doc) != nil {
			continue
		}
		found := false
		var walk func(any)
		walk = func(d any) {
			switch x := d.(type) {
			case map[string]any:
				for k, e := range x {
					if strings.EqualFold(k, name) {
						switch e.(type) {
						case string, json.Number:
							found = found || same(fmt.Sprint(e), v)
						}
					}
					walk(e)
				}
			case []any:
				if len(x) == 1 { // a list of others' records says nothing of this one
					walk(x[0])
				}
			}
		}
		walk(doc)
		if found {
			return true
		}
	}
	return false
}
