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

const ruleDrupalJSONAPI = "app.drupal.cve-2026-9082"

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
type DrupalJSONAPI struct{}

func (DrupalJSONAPI) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.drupal-jsonapi",
		Name: "Drupal entity query SQL injection through JSON:API (CVE-2026-9082)",
		Description: "On Drupal's JSON:API, filters a node collection with an IN value whose array key holds a marker and a " +
			"parenthesis: PDO's error showing the marker in the SQL means anyone writes into the query (PostgreSQL sites).",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "drupal", "php", "sqli"},
		Rules:         []string{ruleDrupalJSONAPI},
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
