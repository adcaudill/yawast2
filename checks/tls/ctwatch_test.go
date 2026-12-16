package tlscheck

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/dnsx/dnsxtest"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestCTWatch: certificates from Cert Spotter are judged against the CAA
// records that govern each name: a recent one from a CA they don't allow
// is firm, an older one tentative; issuewild governs wildcards; a name
// whose CNAME target has no records falls back to its own parent's (RFC
// 8659); a CAA set with only issuewild leaves other names open; revoked
// and expired certificates, and issuers with no CAA domains, are skipped.
func TestCTWatch(t *testing.T) {
	now := time.Now().UTC()
	cert := func(id, issuer string, caa []string, names []string, age time.Duration, revoked bool) map[string]any {
		return map[string]any{"id": id, "cert_sha256": "sha-" + id, "dns_names": names,
			"not_before": now.Add(-age).Format(time.RFC3339), "not_after": now.Add(60 * 24 * time.Hour).Format(time.RFC3339),
			"revoked": revoked, "issuer": map[string]any{"friendly_name": issuer, "name": "CN=" + issuer, "caa_domains": caa}}
	}
	day := 24 * time.Hour
	certs := []map[string]any{
		cert("1", "Let's Encrypt", []string{"letsencrypt.org"}, []string{"www.example.test"}, 5*day, false), // allowed
		cert("2", "Other CA", []string{"other.example"}, []string{"www.example.test"}, 5*day, false),        // firm violation
		cert("3", "Old CA", []string{"old.example"}, []string{"api.example.test"}, 200*day, false),          // tentative violation
		cert("4", "Wild CA", []string{"wild.example"}, []string{"*.example.test"}, 5*day, false),            // allowed by issuewild
		cert("5", "Revoked CA", []string{"bad.example"}, []string{"www.example.test"}, 5*day, true),         // revoked: skipped
		cert("6", "Unknown CA", nil, []string{"www.example.test"}, 5*day, false),                            // no CAA domains: skipped
		cert("7", "Other CA", []string{"other.example"}, []string{"cdn.example.test"}, 5*day, false),        // CNAME, falls back to example.test
		cert("8", "Other CA", []string{"other.example"}, []string{"open.wildonly.test"}, 5*day, false),      // issuewild only: open
	}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("domain") == "" {
			http.Error(w, "no domain", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(certs)
	}))
	defer api.Close()
	prev := ctAPI
	ctAPI = api.URL
	t.Cleanup(func() { ctAPI = prev })

	dnsSrv := dnsxtest.Start(t,
		`example.test. 300 IN CAA 0 issue "letsencrypt.org"`,
		`example.test. 300 IN CAA 0 issuewild "wild.example"`,
		"cdn.example.test. 300 IN CNAME edge.cdn-provider.test.",
		"edge.cdn-provider.test. 300 IN A 192.0.2.1",
		`wildonly.test. 300 IN CAA 0 issuewild "letsencrypt.org"`,
	)
	rep := enginetest.RunWith(t, "https://www.example.test/", engine.Passive,
		engine.Settings{CTWatch: true, DNS: dnsSrv.Client()}, CTWatch{})
	got := map[string]string{}
	for _, f := range enginetest.Find(rep, ruleCTCAAViolation) {
		got[f.Evidence.Data["certificate_sha256"]] = f.Confidence.String()
	}
	want := map[string]string{"sha-2": "firm", "sha-3": "tentative", "sha-7": "firm"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("violations %v, want %v\n%s", got, want, strings.Join(enginetest.RuleIDs(rep), "\n"))
	}
	obs := enginetest.Observations(rep, "tls.ct")
	if len(obs) != 1 || !strings.Contains(strings.Join(obs[0].Items, ";"), "Let's Encrypt: 1") ||
		!strings.Contains(obs[0].Data["other_names"], "api.example.test") {
		t.Errorf("observation %+v", obs)
	}

	// Without --ct-watch, nothing is asked.
	rep = enginetest.RunWith(t, "https://www.example.test/", engine.Passive, engine.Settings{DNS: dnsSrv.Client()}, CTWatch{})
	if len(rep.Findings)+len(enginetest.Observations(rep, "tls.ct")) != 0 {
		t.Errorf("ran without --ct-watch: %+v", rep.Findings)
	}
}
