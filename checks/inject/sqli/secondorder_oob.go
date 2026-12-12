package sqli

import (
	"context"
	"slices"
	"strings"

	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/oob"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// storedOOB stores, through each input the scan seeded, SQL that makes the
// database look up a host of its own (the out-of-band templates for a
// string, which keep the statement whole: no comment, no OR, no second
// statement), and leaves it there. Wherever and whenever the value is put
// in SQL unsafely, during the scan or by something it never sees (a nightly
// job, an admin's report), the lookup names the input and the database.
//
// Query strings are left out: SQL in one is used by the request itself
// (first-order). A form's own request may use it too; the evidence says the
// lookup came when the value was used, not where.
//
// It's code stored on the site, left for later: only at --level dangerous,
// for disposable test systems. A form that creates records gets one per
// template; one that edits a record holds each template in turn (the pages
// fetched again after each), and keeps the last. What's left is noted.
func (r *soRun) storedOOB(ctx context.Context, order []string) {
	templates := storedOOBTemplates(stack.Of(r.env))
	if len(templates) == 0 {
		return
	}
	var left []string
	// payload is the template with a host of its own for sd, reported (by
	// its seed's input) when the host is looked up.
	payload := func(sd *soSeed, ot oobTemplate, sent *inject.OOBProbe) (string, bool) {
		var value string
		host, ok := r.env.OOBHost(func(is []oob.Interaction) (finding.Finding, bool) {
			ev := inject.OOBEvidence(sent, value, is, map[string]string{
				"dbms": ot.dbms, "needs": ot.needs, "stored_by": sd.sub.String(), "stored_value": value,
				"why": "the database looked up the host named in SQL stored through this field, when something used " +
					"the stored value in a query (a page, or work the scan doesn't see)",
			})
			ev.Data["technique"] = "out-of-band (stored)"
			return finding.Finding{
				RuleID: ruleSecondOrder, Confidence: inject.OOBConfidence(is),
				Location: finding.Location{URL: sd.point.URL.String(), Method: sd.point.Method, Parameter: sd.point.Name,
					ParameterIn: string(sd.point.Location)},
				Evidence: ev,
			}, true
		})
		if !ok {
			return "", false
		}
		value = sd.marker + strings.ReplaceAll(ot.tmpl, "{h}", host)
		return value, true
	}
	fits := func(sd *soSeed, v string) bool { return sd.maxLen == 0 || len(v) <= sd.maxLen }
	var edits []*soSub
	for _, ss := range r.subs {
		if ctx.Err() != nil {
			return
		}
		if ss.sub.Kind == "query" {
			// A query string rarely stores: SQL in one is used by the
			// request itself, first-order (inject.sqli's out-of-band test).
			continue
		}
		if ss.edit {
			edits = append(edits, ss)
			continue
		}
		// A record per template.
		for _, ot := range templates {
			sent := &inject.OOBProbe{}
			values := map[string]string{}
			for _, sd := range ss.seeds {
				if v, ok := payload(sd, ot, sent); ok && fits(sd, v) {
					values[sd.point.Name] = v
				}
			}
			if len(values) == 0 {
				continue
			}
			sent.Sent(r.submitValues(ctx, ss, values))
		}
		left = append(left, ss.sub.String()+" (a record per database)")
	}
	// Edit forms hold each template in turn, all at once, and the pages are
	// fetched after each: what uses the value now looks it up.
	for _, ot := range templates {
		if len(edits) == 0 || ctx.Err() != nil {
			break
		}
		for _, ss := range edits {
			sent := &inject.OOBProbe{}
			values := map[string]string{}
			for _, sd := range ss.seeds {
				if v, ok := payload(sd, ot, sent); ok && fits(sd, v) {
					values[sd.point.Name] = v
				}
			}
			if len(values) > 0 {
				sent.Sent(r.submitValues(ctx, ss, values))
			}
		}
		for _, u := range order {
			if ctx.Err() != nil {
				break
			}
			_, _ = r.env.HTTP.Get(ctx, u)
		}
	}
	for _, ss := range edits {
		left = append(left, ss.sub.String()+" (the last database's)")
	}
	if len(order) > 0 && len(r.subs) > len(edits) {
		// The records made: the pages that list them use them now.
		for _, u := range order {
			if ctx.Err() != nil {
				break
			}
			_, _ = r.env.HTTP.Get(ctx, u)
		}
	}
	if len(left) > 0 {
		r.env.Note("second-order SQL injection testing (--level dangerous) left SQL that looks up an out-of-band " +
			"host stored through: " + strings.Join(left, ", ") + "; lookups are reported until the scan ends " +
			"(--oob-wait); remove what it left (text starting \"yw\")")
	}
}

// submitValues stores values through a submission (a form or query string
// at once, a JSON body field by field), and returns the response.
func (r *soRun) submitValues(ctx context.Context, ss *soSub, values map[string]string) *httpx.Exchange {
	if ss.sub.Kind == "json" {
		var last *httpx.Exchange
		for _, sd := range ss.seeds {
			if v, ok := values[sd.point.Name]; ok {
				if ex, err := r.store.SendJSON(ctx, sd.point, v); err == nil {
					last = ex
				}
			}
		}
		return last
	}
	ex, _ := r.store.Submit(ctx, ss.sub, values)
	return ex
}

// storedOOBTemplates are the out-of-band templates for a stored string:
// those for a string context that keep the statement whole, for the
// database identified (all of them when none is), Oracle's lookup last (an
// edit form keeps the last).
func storedOOBTemplates(p *stack.Profile) []oobTemplate {
	var known []string
	for dbms, key := range profileDBMS {
		if p.Has(stack.Database, key, stack.Firm) {
			known = append(known, dbms)
		}
	}
	if p.Has(stack.Database, "mariadb", stack.Firm) {
		known = append(known, "MySQL")
	}
	var out []oobTemplate
	for _, ot := range oobTemplates {
		if ot.context != "string" || truncates(ot.tmpl) || (len(known) > 0 && !slices.Contains(known, ot.dbms)) {
			continue
		}
		out = append(out, ot)
	}
	slices.SortStableFunc(out, func(a, b oobTemplate) int {
		rank := func(t oobTemplate) int {
			if strings.Contains(t.tmpl, "UTL_INADDR") {
				return 1
			}
			return 0
		}
		return rank(a) - rank(b)
	})
	return out
}
