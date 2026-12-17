package web_test

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/adcaudill/yawast2/checks/web"
	"github.com/adcaudill/yawast2/internal/certtest"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/httpx"
)

// TestClientCertCheck: a server that wants any certificate (refusing none,
// taking a made-up one) is reported; one that verifies against its CA isn't.
func TestClientCertCheck(t *testing.T) {
	t.Parallel()
	ca := certtest.NewCA("lab CA")
	client, _, _ := ca.Issue("lab-client", false)
	for _, tc := range []struct {
		name   string
		auth   tls.ClientAuthType
		report bool
	}{{"any certificate", tls.RequestClientCert, true}, {"verified", tls.VerifyClientCertIfGiven, false}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if len(r.TLS.PeerCertificates) == 0 {
					http.Error(w, "a client certificate is required", http.StatusForbidden)
					return
				}
				_, _ = io.WriteString(w, "welcome")
			}))
			srv.TLS = &tls.Config{ClientAuth: tc.auth, ClientCAs: ca.Pool}
			srv.StartTLS()
			defer srv.Close()
			opts := httpx.DefaultOptions()
			opts.ClientCert = &client
			rep := enginetest.RunWithOptions(t, srv.URL+"/", engine.Safe, engine.Settings{}, opts, web.ClientCert{})
			got := slices.Contains(enginetest.RuleIDs(rep), "tls.client-cert.untrusted-accepted")
			obs := enginetest.Observations(rep, "tls.client-auth")
			if got != tc.report || len(obs) != 1 || obs[0].Data["scan_certificate"] != "200" {
				t.Errorf("reported %v, observation %+v", got, obs)
			}
		})
	}
}
