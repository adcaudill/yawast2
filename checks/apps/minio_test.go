package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// minioSite is MinIO; cluster answers the bootstrap check with its
// environment.
func minioSite(cluster bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "MinIO")
		switch r.URL.Path {
		case "/minio/health/live":
		case "/minio/bootstrap/v1/verify":
			if cluster && r.Method == http.MethodPost {
				fmt.Fprint(w, `{"MinioEndpoints":[],"MinioEnv":{"MINIO_ROOT_USER":"minioadmin","MINIO_ROOT_PASSWORD":"s3cret-root"}}`)
				return
			}
			w.WriteHeader(http.StatusBadRequest)
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	})
}

func TestMinIOBootstrap(t *testing.T) {
	t.Parallel()
	for _, cluster := range []bool{true, false} {
		srv := httptest.NewServer(minioSite(cluster))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, MinIOBootstrap{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleMinIOEnv
		if got != cluster {
			t.Errorf("cluster %v: %v", cluster, rep.Findings)
		}
		if got && strings.Contains(fmt.Sprintf("%+v", rep.Findings[0].Evidence), "s3cret-root") {
			t.Errorf("the root password was kept")
		}
	}
}
