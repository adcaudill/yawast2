package apps

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(MinIOBootstrap{}) }

const ruleMinIOEnv = "app.minio.cve-2023-28432"

// MinIOBootstrap checks MinIO for CVE-2023-28432 (before
// RELEASE.2023-03-20T20-16-18Z, in cluster mode): the nodes' bootstrap
// check, /minio/bootstrap/v1/verify, answers anyone with the server's
// environment, MINIO_ROOT_USER and MINIO_ROOT_PASSWORD with it: the
// administrator's credentials. Exploited widely (CISA KEV).
//
// On MinIO (its liveness probe's Server header), it posts that endpoint: an answer holding
// MinioEnv is the finding. Only the variables' names are kept, not their
// values, nor the body. One POST without a body. Validated on a
// RELEASE.2023-02-27 cluster and the same release as a single node (which
// the flaw doesn't reach) in test/labs/minio.
type MinIOBootstrap struct{}

func (MinIOBootstrap) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.minio-bootstrap",
		Name: "MinIO cluster environment disclosure (CVE-2023-28432)",
		Description: "On MinIO, posts /minio/bootstrap/v1/verify: an answer holding the server's environment means " +
			"its root credentials are readable without credentials. Only variable names are kept.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "minio", "go", "disclosure"},
		Rules:         []string{ruleMinIOEnv},
	}
}

func (MinIOBootstrap) Run(ctx context.Context, env *engine.Env) error {
	// MinIO's root is a 403 (which the collected pages leave out): its
	// liveness probe names it.
	live, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/minio/health/live"}).String())
	if err != nil || !strings.HasPrefix(live.Response.Header.Get("Server"), "MinIO") {
		return nil
	}
	u := env.Target.ResolveReference(&url.URL{Path: "/minio/bootstrap/v1/verify"}).String()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, nil)
	if err != nil {
		return nil
	}
	ex, err := env.HTTP.Do(req)
	if err != nil || ex.Response.StatusCode != http.StatusOK {
		return nil
	}
	var v struct {
		MinioEnv map[string]string `json:"MinioEnv"`
	}
	if json.Unmarshal(ex.Body, &v) != nil || len(v.MinioEnv) == 0 {
		return nil
	}
	var names []string
	for k := range v.MinioEnv {
		names = append(names, k)
	}
	sort.Strings(names)
	ev := ex.Evidence()
	if ev.Response != nil {
		ev.Response.Body = "" // the environment: kept out of the report
	}
	ev.Highlight = "MinioEnv"
	ev.Data = map[string]string{"variables": strings.Join(names, ", "),
		"shown": "the bootstrap check returned the server's environment without credentials (values not kept)"}
	env.Emit(finding.Finding{RuleID: ruleMinIOEnv, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: u, Method: http.MethodPost}, Evidence: ev})
	return nil
}
