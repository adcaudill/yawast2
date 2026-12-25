// Package hpp detects client-side HTTP parameter pollution: input written
// into a page's links and form actions without URL encoding, so an encoded
// "&" in it adds a parameter of its own to them.
package hpp

import (
	"context"
	"net/url"
	"slices"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Check{}) }

const rule = "inject.hpp.client"

// Check tests each query and form parameter whose value the page writes
// into a link or a form action's URL: it appends "&" (sent encoded, as
// %26) and a parameter of its own. The page's links or form actions then
// having that parameter, as a separate one, is the finding: the value was
// HTML-encoded at most, not URL-encoded, so whoever writes a link to the
// page decides the parameters of the links on it (a vote, a transfer, a
// language, a redirect). A value that is URL-encoded stays one parameter.
type Check struct{}

func (Check) Meta() engine.Meta {
	return engine.Meta{
		ID:   "inject.hpp",
		Name: "HTTP parameter pollution (client side)",
		Description: "For parameters written into a page's links or form actions, appends an encoded \"&\" and a " +
			"parameter of its own, and reports those where the links or form actions get it as a separate parameter.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Escalates:     []engine.Escalation{engine.FormsEscalation},
		Tags:          []string{"injection"},
		Rules:         []string{rule},
	}
}

func (Check) Run(ctx context.Context, env *engine.Env) error {
	// One finding for each parameter, with the other pages that write it
	// into their links: Dolibarr's lists all do it for the same few, which
	// made a hundred findings.
	var found []*finding.Finding
	others := map[string][]string{}
	defer func() {
		for _, f := range found {
			if o := others[f.Location.Parameter]; len(o) > 0 {
				f.Evidence.Data["also_on"] = strings.Join(o, "\n")
			}
			env.Emit(*f)
		}
	}()
	for ctx, p := range facts.EachPoint(ctx, env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !env.AllowsPoint(p) || (p.Location != inject.LocQuery && p.Location != inject.LocForm) {
			continue
		}
		f := test(ctx, env, p)
		if f == nil {
			continue
		}
		if slices.ContainsFunc(found, func(o *finding.Finding) bool { return o.Location.Parameter == p.Name }) {
			others[p.Name] = append(others[p.Name], p.Method+" "+p.URL.String())
			continue
		}
		found = append(found, f)
	}
	return nil
}

func send(ctx context.Context, env *engine.Env, p inject.Point, payload string) (*httpx.Exchange, error) {
	req, err := p.Build(ctx, payload, inject.Append)
	if err != nil {
		return nil, err
	}
	return env.HTTP.Do(req)
}

// pageURLs are the URLs of a page's links and form actions.
func pageURLs(ex *httpx.Exchange) []*url.URL {
	if !strings.Contains(strings.ToLower(ex.Response.Header.Get("Content-Type")), "html") {
		return nil
	}
	links, forms := htmlx.ParseLinks(ex.Request.URL, ex.Body)
	var out []*url.URL
	for _, l := range links {
		out = append(out, l.URL)
	}
	for _, f := range forms {
		if f.Action != nil {
			out = append(out, f.Action)
		}
	}
	return out
}

func test(ctx context.Context, env *engine.Env, p inject.Point) *finding.Finding {
	// Written into a link's or form action's query at all?
	marker := inject.Letters(10)
	ex, err := send(ctx, env, p, marker)
	if err != nil {
		return nil
	}
	inURL := false
	for _, u := range pageURLs(ex) {
		inURL = inURL || strings.Contains(u.RawQuery, marker)
	}
	if !inURL {
		return nil
	}
	name, value := "yw"+inject.Letters(6), inject.Letters(8)
	payload := marker + "&" + name + "=" + value
	ex, err = send(ctx, env, p, payload)
	if err != nil {
		return nil
	}
	for _, u := range pageURLs(ex) {
		if u.Query().Get(name) != value {
			continue
		}
		ev := ex.Evidence()
		ev.Payload = payload
		ev.Highlight = name + "=" + value
		ev.Data = map[string]string{"polluted": u.String()}
		return &finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: p.URL.String(), Method: p.Method, Parameter: p.Name, ParameterIn: string(p.Location)},
			Evidence: ev}
	}
	return nil
}
