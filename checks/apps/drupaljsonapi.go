package apps

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(DrupalJSONAPI{}) }

const (
	ruleDrupalJSONAPI       = "app.drupal.cve-2026-9082"
	ruleDrupalJSONAPIAccess = "app.drupal.cve-2026-154269"
)

// DrupalJSONAPI checks Drupal on PostgreSQL for CVE-2026-9082 (8.9 up to
// 10.4.10, 10.5.10, 10.6.9, 11.1.10, 11.2.12 and 11.3.10): the PostgreSQL
// entity query's condition puts the keys of an IN condition's value array
// into its placeholder names, and JSON:API builds that array from the
// query string (filter[x][condition][value][KEY]), so anyone writes into
// the SQL. Exploited in the wild.
//
// Where /jsonapi lists node collections, it filters one by title IN, first
// with a numeric key (the control: answered), then with a key holding a
// random marker and a parenthesis: PDO's error (SQLSTATE) with the marker
// in the SQL it shows is the finding. One malformed query, refused by the
// database; nothing is read past the error. MySQL, MariaDB and SQLite
// sites aren't affected (their condition doesn't take the keys).
//
// CVE-2026-154269 (before 10.6.24, 11.4.15, 11.5.1, 12.0.1): JSON:API's
// filters reach fields past their access checks, among them a path that
// continues through a reference's meta property
// (uid.meta.drupal_internal__target_id.entity...), which reaches the
// users' e-mail addresses and password hashes, one character at a time.
// It filters the collection by uid.meta.drupal_internal__target_id.
// entity.uuid starting with a random marker (no user's UUID does): answered
// (200) where fixed releases refuse the path (400, "Invalid nested
// filtering") is the finding (firm). Nothing restricted is read.
type DrupalJSONAPI struct{}

func (DrupalJSONAPI) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.drupal-jsonapi",
		Name: "Drupal JSON:API SQL injection and access bypass (CVE-2026-9082, CVE-2026-154269)",
		Description: "On Drupal's JSON:API, filters a node collection with an IN value whose array key holds a marker and a " +
			"parenthesis: PDO's error showing the marker in the SQL means anyone writes into the query (PostgreSQL sites).",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "drupal", "php", "sqli"},
		Rules:         []string{ruleDrupalJSONAPI, ruleDrupalJSONAPIAccess},
	}
}

func (DrupalJSONAPI) Run(ctx context.Context, env *engine.Env) error {
	index, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/jsonapi"}).String())
	if err != nil || index.Response.StatusCode != http.StatusOK {
		return nil
	}
	var idx struct {
		Links map[string]json.RawMessage `json:"links"`
	}
	if json.Unmarshal(index.Body, &idx) != nil {
		return nil
	}
	var collections []string
	for k := range idx.Links {
		if strings.HasPrefix(k, "node--") {
			collections = append(collections, strings.TrimPrefix(k, "node--"))
		}
	}
	if len(collections) == 0 {
		return nil
	}
	sort.Strings(collections)
	bundle := collections[0]
	filter := func(key string) *httpx.Exchange {
		q := url.Values{}
		q.Set("filter[yw][condition][path]", "title")
		q.Set("filter[yw][condition][operator]", "IN")
		q.Set("filter[yw][condition][value]["+key+"]", "yawast")
		u := env.Target.ResolveReference(&url.URL{Path: "/jsonapi/node/" + bundle, RawQuery: q.Encode()})
		ex, err := env.HTTP.Get(ctx, u.String())
		if err != nil {
			return nil
		}
		return ex
	}
	if ctl := filter("0"); ctl == nil || ctl.Response.StatusCode != http.StatusOK {
		return nil
	}
	drupalJSONAPIAccess(ctx, env, bundle)
	marker := "yawast" + strings.ToLower(inject.Letters(8))
	ex := filter(marker + ")")
	if ex == nil || ex.Response.StatusCode != http.StatusInternalServerError || !bytes.Contains(ex.Body, []byte("SQLSTATE")) ||
		!bytes.Contains(ex.Body, []byte(marker+")")) {
		return nil
	}
	ev := ex.Evidence()
	ev.Payload = "filter[yw][condition][value][" + marker + ")]=yawast"
	ev.Highlight = "SQLSTATE"
	ev.Data = map[string]string{"collection": "node--" + bundle, "shown": "the IN condition's array key went into the SQL as " +
		"written: PDO refused the query (SQLSTATE) and its SQL showed the key, where a numeric key was answered"}
	env.Emit(finding.Finding{RuleID: ruleDrupalJSONAPI, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: ex.Request.URL.String(), Method: http.MethodGet,
			Parameter: "filter[yw][condition][value]", ParameterIn: "query"}, Evidence: ev})
	return nil
}

// drupalJSONAPIAccess is CVE-2026-154269's probe: a filter path through a
// reference's meta property, which fixed releases refuse.
func drupalJSONAPIAccess(ctx context.Context, env *engine.Env, bundle string) {
	const path = "uid.meta.drupal_internal__target_id.entity.uuid"
	q := url.Values{}
	q.Set("filter[yw][condition][path]", path)
	q.Set("filter[yw][condition][operator]", "STARTS_WITH")
	q.Set("filter[yw][condition][value]", "yawast"+strings.ToLower(inject.Letters(8)))
	u := env.Target.ResolveReference(&url.URL{Path: "/jsonapi/node/" + bundle, RawQuery: q.Encode()})
	ex, err := env.HTTP.Get(ctx, u.String())
	if err != nil || ex.Response.StatusCode != http.StatusOK || !bytes.Contains(ex.Body, []byte(`"data"`)) ||
		bytes.Contains(ex.Body, []byte("Invalid nested filtering")) {
		return
	}
	ev := ex.Evidence()
	ev.Payload = "filter[yw][condition][path]=" + path
	ev.Data = map[string]string{"collection": "node--" + bundle, "shown": "JSON:API took a filter path through a reference's " +
		"meta property, which fixed releases refuse (\"Invalid nested filtering\"): such paths reach users' e-mail addresses " +
		"and password hashes past their access checks (nothing restricted was read)"}
	env.Emit(finding.Finding{RuleID: ruleDrupalJSONAPIAccess, Confidence: finding.ConfidenceFirm,
		Location: finding.Location{URL: u.String(), Method: http.MethodGet, Parameter: "filter[yw][condition][path]", ParameterIn: "query"},
		Evidence: ev})
}
