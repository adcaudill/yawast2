package apps

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(SolrReplication{}) }

const ruleSolrReplication = "app.solr.cve-2021-27905"

// solrFetchWait is how long the replication fetch, which runs in the
// background, is given before its details are read.
var solrFetchWait = 4 * time.Second

// SolrReplication checks Apache Solr for CVE-2021-27905 (7.0.0 to 8.8.1):
// a core's replication handler fetches an index from whatever masterUrl
// (leaderUrl) it's given, so anyone makes the server send requests to any
// host it can reach (internal services, cloud metadata). 8.8.2 holds the
// URL to its allow list (shardsWhitelist).
//
// Where Solr lists its cores without credentials, it asks the first core
// to fetch from a host that doesn't exist (a .invalid name, which resolves
// nowhere), then reads the handler's details: the made-up URL there with a
// failed fetch means Solr tried to reach it; 8.8.2 refuses it before
// trying and records nothing. Nothing is fetched (the host doesn't exist),
// and the core's index is untouched; its replication details keep the
// failed attempt, so it runs at --level intrusive.
type SolrReplication struct{}

func (SolrReplication) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.solr-replication",
		Name: "Apache Solr replication fetches any URL (CVE-2021-27905)",
		Description: "On Solr listing its cores, asks a core's replication handler to fetch from a host that doesn't " +
			"exist, then reads its details: the URL there with a failed fetch means Solr requests any URL it's given. " +
			"Nothing is fetched; the failed attempt stays in the core's replication details.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Intrusive,
		Tags:          []string{"apps", "solr", "java", "ssrf"},
		Rules:         []string{ruleSolrReplication},
	}
}

func (SolrReplication) Run(ctx context.Context, env *engine.Env) error {
	for _, base := range []string{"/solr/", "/"} {
		if err := ctx.Err(); err != nil {
			return err
		}
		ex, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: base + "admin/cores", RawQuery: "action=STATUS&wt=json"}).String())
		if err != nil || ex.Response.StatusCode != http.StatusOK {
			continue
		}
		var status struct {
			Status map[string]json.RawMessage `json:"status"`
		}
		if json.Unmarshal(ex.Body, &status) != nil || len(status.Status) == 0 {
			continue
		}
		cores := make([]string, 0, len(status.Status))
		for c := range status.Status {
			cores = append(cores, c)
		}
		sort.Strings(cores)
		if f := solrFetch(ctx, env, base, cores[0]); f != nil {
			env.Emit(*f)
		}
		return nil
	}
	return nil
}

// solrFetch asks core's replication handler to fetch from a made-up host
// and reads back what it tried.
func solrFetch(ctx context.Context, env *engine.Env, base, core string) *finding.Finding {
	handler := base + url.PathEscape(core) + "/replication"
	leader := "http://yw" + strings.ToLower(inject.Letters(10)) + ".invalid/solr/" + url.PathEscape(core)
	q := url.Values{"command": {"fetchindex"}, "masterUrl": {leader}, "leaderUrl": {leader}, "wt": {"json"}}
	fetch := env.Target.ResolveReference(&url.URL{Path: handler, RawQuery: q.Encode()}).String()
	sent, err := env.HTTP.Get(ctx, fetch)
	if err != nil || sent.Response.StatusCode != http.StatusOK {
		return nil
	}
	select {
	case <-ctx.Done():
		return nil
	case <-time.After(solrFetchWait):
	}
	details, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: handler, RawQuery: "command=details&wt=json"}).String())
	if err != nil || details.Response.StatusCode != http.StatusOK {
		return nil
	}
	var d struct {
		Details struct {
			Slave map[string]json.RawMessage `json:"slave"`
		} `json:"details"`
	}
	if json.Unmarshal(details.Body, &d) != nil {
		return nil
	}
	var tried string
	for _, k := range []string{"masterUrl", "leaderUrl"} {
		if raw, ok := d.Details.Slave[k]; ok {
			_ = json.Unmarshal(raw, &tried)
		}
	}
	if tried != leader {
		return nil
	}
	failed := ""
	if raw, ok := d.Details.Slave["timesFailed"]; ok {
		failed = strings.Trim(string(raw), `"`)
	}
	ev := details.Evidence()
	ev.Payload = "command=fetchindex&masterUrl=" + leader
	ev.Highlight = leader
	ev.Related = append(ev.Related, sent.Exchange("The fetch, answered OK (it runs in the background)"))
	ev.Data = map[string]string{"core": core, "leader": leader, "times_failed": failed,
		"shown": "the core's replication handler took " + leader + " (a host that doesn't exist) as the index to fetch " +
			"and tried it (its details name the URL, with a failed fetch): it requests any URL it's given"}
	n, _ := strconv.Atoi(failed)
	conf := finding.ConfidenceFirm
	if n > 0 {
		conf = finding.ConfidenceCertain
	}
	return &finding.Finding{RuleID: ruleSolrReplication, Confidence: conf,
		Location: finding.Location{URL: env.Target.ResolveReference(&url.URL{Path: handler}).String(), Method: http.MethodGet,
			Parameter: "masterUrl", ParameterIn: "query"}, Evidence: ev}
}
