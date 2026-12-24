package auth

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
	"strings"

	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(MassAssignment{}) }

const (
	ruleMassField     = "auth.mass-assignment.field"
	ruleMassPrivilege = "auth.mass-assignment.privilege"
)

// maxMassEndpoints bounds the update requests tested.
const maxMassEndpoints = 5

// privilegeField names fields that grant rights: never sent below
// --level dangerous.
var privilegeField = regexp.MustCompile(`(?i)^(?:is_?)?(?:admin|administrator|superuser|staff|root)$|^(?:role|roles|permissions?|groups?|scopes?|access_?level|user_?type|account_?type)$`)

// notHarmless names fields that are more than text the user owns: who the
// account is, how it signs in, what it may do, its state, or another
// record's ID. None is changed to test for mass assignment.
var notHarmless = regexp.MustCompile(`(?i)id$|uuid|user_?name|login|e-?mail|phone|mobile|pass|token|secret|key|hash|salt|otp|mfa|totp|` +
	`role|admin|perm|group|scope|owner|org|tenant|account|plan|tier|level|type|balance|credit|price|amount|status|state|` +
	`verified|confirmed|active|enabled|disabled|locked|banned|deleted|created|updated|modified|expires|date|time|url|domain`)

// MassAssignment finds update APIs that assign fields their own page
// never sends (ASVS V8.2.3, V15.3.3), on the scan's own account only.
//
// Updates come from the requests signed-in pages' scripts would send
// (discovery.render, which holds them): a PUT, PATCH, or POST of a JSON
// object. An update is tested only when a GET of the same URL, with the
// scan's session, answers a JSON object whose username, login, or email
// field is the scan's account's, so the record is the scan's own; and not
// when the safety filter holds it.
//
// Each update sent is rebuilt from the record as the GET shows it: the
// fields the page sends keep their current values, so nothing the user
// sees changes, and one field the record shows but the page doesn't send
// is added. A text field (a bio, a nickname) is set to a random marker; at
// --level dangerous, a field that grants rights (role, is_admin) is raised
// one step. The record is read again, and the field is set back to what it
// was (and checked), whatever happened.
type MassAssignment struct{}

func (MassAssignment) Meta() engine.Meta {
	return engine.Meta{
		ID:   "auth.mass-assignment",
		Name: "Mass assignment",
		Description: "On the scan's own account (signed in), adds to a JSON update request a text field the record shows " +
			"but the page never sends, set to a random marker, checks whether it was saved, and restores it.",
		Phase:         engine.PhaseActive,
		Writes:        true,
		Intrusiveness: engine.Intrusive,
		Escalates: []engine.Escalation{{Level: engine.Dangerous,
			Adds: "Also tries a field that grants rights (role, is_admin) on the scan's account, raising it one step, then restores it."}},
		Tags:  []string{"auth"},
		Rules: []string{ruleMassField, ruleMassPrivilege},
	}
}

func (MassAssignment) Run(ctx context.Context, env *engine.Env) error {
	if _, ok := engine.Get(env.KB, facts.Session); !ok {
		return nil // the scan's own account is the only one changed
	}
	who := ownIdentity(env)
	if len(who) == 0 {
		return nil
	}
	seen := map[string]bool{}
	tested := 0
	for _, r := range engine.Slice(env.KB, facts.APIRequests) {
		if ctx.Err() != nil || tested >= maxMassEndpoints {
			break
		}
		u, body, ok := updateRequest(env, r)
		if !ok || seen[r.Method+" "+u.Path] {
			continue
		}
		seen[r.Method+" "+u.Path] = true
		if inject.HazardOf(r.Method, u, inject.Signals{}).Found() {
			continue
		}
		record, ok := readRecord(ctx, env, u, who)
		if !ok {
			continue
		}
		tested++
		testMass(ctx, env, r, u, body, record)
	}
	return nil
}

// ownIdentity is how a record names the scan's account: its username and
// email address, lower case.
func ownIdentity(env *engine.Env) []string {
	var out []string
	if env.Settings.Auth == nil {
		return nil
	}
	if a := env.Settings.Auth.Primary(); a != nil {
		for _, v := range []string{a.User(), a.EmailOf()} {
			if v = strings.ToLower(strings.TrimSpace(v)); len(v) >= 3 && !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
	}
	return out
}

// updateRequest is a captured request that updates a JSON record on the
// target: its URL and body.
func updateRequest(env *engine.Env, r browser.Request) (*url.URL, map[string]any, bool) {
	if r.Method != http.MethodPut && r.Method != http.MethodPatch && r.Method != http.MethodPost {
		return nil, nil, false
	}
	if !strings.Contains(strings.ToLower(r.ContentType), "json") {
		return nil, nil, false
	}
	u, err := url.Parse(r.URL)
	if err != nil || !strings.EqualFold(u.Host, env.Target.Host) {
		return nil, nil, false
	}
	var body map[string]any
	if json.Unmarshal([]byte(r.Body), &body) != nil || len(body) == 0 {
		return nil, nil, false
	}
	return u, body, true
}

// readRecord GETs the update's URL with the scan's session: a JSON object
// that names the scan's account.
func readRecord(ctx context.Context, env *engine.Env, u *url.URL, who []string) (map[string]any, bool) {
	// The page's script used it, signed in.
	ex, err := env.HTTP.Get(httpx.NeedsSession(ctx), u.String())
	if err != nil || ex.Response.StatusCode != http.StatusOK {
		return nil, false
	}
	var rec map[string]any
	if json.Unmarshal(ex.Body, &rec) != nil {
		return nil, false
	}
	for k, v := range rec {
		if s, ok := v.(string); ok && ownerField.MatchString(k) && slices.Contains(who, strings.ToLower(strings.TrimSpace(s))) {
			return rec, true
		}
	}
	return nil, false
}

// ownerField names a record's fields that say whose it is (not a
// display name, which anyone may share).
var ownerField = regexp.MustCompile(`(?i)^(?:user_?name|user|login|e-?mail|email_?address|handle|account)$`)

// testMass tries, on one update, a text field the page doesn't send, and
// at --level dangerous a field that grants rights.
func testMass(ctx context.Context, env *engine.Env, r browser.Request, u *url.URL, sent, record map[string]any) {
	// The page's fields, at their current values: the update changes
	// nothing the user sees.
	base := map[string]any{}
	for k, v := range sent {
		if cur, ok := record[k]; ok {
			base[k] = cur
		} else {
			base[k] = v
		}
	}
	extra := slices.Sorted(maps.Keys(record))
	extra = slices.DeleteFunc(extra, func(k string) bool { _, ok := sent[k]; return ok })

	// A text field, set to a marker.
	for _, k := range extra {
		s, ok := record[k].(string)
		if !ok || notHarmless.MatchString(k) || privilegeField.MatchString(k) {
			continue
		}
		marker := "yawast-" + inject.Token(10)
		if took, ex := tryField(ctx, env, r, u, base, k, marker, s); took {
			ev := ex.Evidence()
			ev.Payload = fmt.Sprintf(`"%s": %q`, k, marker)
			ev.Data = map[string]string{"field": k, "sent": strings.Join(slices.Sorted(maps.Keys(sent)), ", "),
				"restored": restoredText(ctx, env, u, k, s)}
			env.Emit(finding.Finding{RuleID: ruleMassField, Confidence: finding.ConfidenceCertain,
				Location: finding.Location{URL: u.String(), Method: r.Method, Parameter: k, ParameterIn: "body-json"},
				Key:      r.Method + " " + u.Path, Evidence: ev})
		}
		break // one text field shows it
	}

	if !env.Allows(engine.Dangerous) {
		return
	}
	for _, k := range extra {
		if !privilegeField.MatchString(k) {
			continue
		}
		raised, ok := raise(record[k])
		if !ok {
			continue
		}
		if took, ex := tryField(ctx, env, r, u, base, k, raised, record[k]); took {
			ev := ex.Evidence()
			ev.Payload = fmt.Sprintf(`"%s": %v`, k, jsonText(raised))
			ev.Data = map[string]string{"field": k, "was": jsonText(record[k]), "set_to": jsonText(raised),
				"restored": restoredText(ctx, env, u, k, record[k])}
			env.Emit(finding.Finding{RuleID: ruleMassPrivilege, Confidence: finding.ConfidenceCertain,
				Location: finding.Location{URL: u.String(), Method: r.Method, Parameter: k, ParameterIn: "body-json"},
				Key:      r.Method + " " + u.Path, Evidence: ev})
		}
		return // one is enough
	}
}

// raise is a privilege field's value one step up: false to true, a role
// name to "admin".
func raise(v any) (any, bool) {
	switch x := v.(type) {
	case bool:
		return !x, !x
	case string:
		if strings.EqualFold(x, "admin") {
			return nil, false
		}
		return "admin", true
	}
	return nil, false
}

// tryField sends the update with k set to v, reads the record, and sets k
// back to was. It reports whether the record took v.
func tryField(ctx context.Context, env *engine.Env, r browser.Request, u *url.URL, base map[string]any, k string, v, was any) (bool, *httpx.Exchange) {
	ex, err := sendUpdate(ctx, env, r, u, base, k, v)
	if err != nil {
		return false, nil
	}
	defer func() { _, _ = sendUpdate(ctx, env, r, u, base, k, was) }()
	if ex.Response.StatusCode >= 300 {
		return false, nil
	}
	after, err := env.HTTP.Get(ctx, u.String())
	if err != nil {
		return false, nil
	}
	var rec map[string]any
	if json.Unmarshal(after.Body, &rec) != nil {
		return false, nil
	}
	return jsonText(rec[k]) == jsonText(v), ex
}

// sendUpdate sends the update, the page's fields and k set to v, with the
// scan's session and the page's own headers (a CSRF token).
func sendUpdate(ctx context.Context, env *engine.Env, r browser.Request, u *url.URL, base map[string]any, k string, v any) (*httpx.Exchange, error) {
	body := maps.Clone(base)
	body[k] = v
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, u.String(), bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	for name, val := range r.Headers {
		if strings.HasPrefix(strings.ToLower(name), "x-") {
			req.Header.Set(name, val)
		}
	}
	req.Header.Set("Content-Type", "application/json")
	return env.HTTP.Do(req)
}

// restoredText says whether k is back to was.
func restoredText(ctx context.Context, env *engine.Env, u *url.URL, k string, was any) string {
	ex, err := env.HTTP.Get(ctx, u.String())
	if err != nil {
		return "unknown"
	}
	var rec map[string]any
	if json.Unmarshal(ex.Body, &rec) != nil {
		return "unknown"
	}
	if jsonText(rec[k]) == jsonText(was) {
		return "yes"
	}
	return "no: it is " + jsonText(rec[k])
}

func jsonText(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
