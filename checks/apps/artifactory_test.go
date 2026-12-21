package apps

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

const artifactoryTestToken = "eyJhbGciOiJSUzI1NiJ9." //nolint:gosec // a JWT header for a test, not a credential

// artifactorySite answers as Artifactory at version; leaky issues the
// anonymous token through the trailing slash, as before CVE-2026-42018's fix.
func artifactorySite(version string, leaky bool) http.Handler {
	claims := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"jfac@01abc/users/anonymous","scp":"applied-permissions/user"}`))
	token := artifactoryTestToken + claims + ".c2lnbmF0dXJlc2lnbmF0dXJl"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/access/api/v1/system/ping":
			fmt.Fprint(w, "OK")
		case r.URL.Path == "/access/api/v1/aws/token/" && leaky && r.Method == http.MethodPost:
			fmt.Fprintf(w, `{"access_token":"%s","expires_in":60,"token_type":"Bearer"}`, token)
		case strings.HasPrefix(r.URL.Path, "/access/api/v1/aws/token"):
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"errors":[{"code":"UNAUTHORIZED","message":"HTTP 401 Unauthorized"}]}`)
		case r.URL.Path == "/artifactory/api/system/version" && r.Header.Get("Authorization") == "Bearer "+token:
			fmt.Fprintf(w, `{"version":"%s","revision":"1","license":"ArtifactoryOSS"}`, version)
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	})
}

func TestArtifactory(t *testing.T) {
	t.Parallel()
	all := "[app.artifactory.cve-2026-42016 app.artifactory.cve-2026-42018 app.artifactory.cve-2026-82329]"
	for _, tt := range []struct {
		version string
		leaky   bool
		want    string
	}{
		{"7.133.10", true, all},
		{"7.133.27", true, "[app.artifactory.cve-2026-42018 app.artifactory.cve-2026-82329]"},
		{"7.146.38", true, "[app.artifactory.cve-2026-42018]"},
		{"7.161.19", true, "[app.artifactory.cve-2026-42018 app.artifactory.cve-2026-82329]"},
		{"7.133.29", false, "[]"},
	} {
		srv := httptest.NewServer(artifactorySite(tt.version, tt.leaky))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, Artifactory{})
		srv.Close()
		var got []string
		for _, f := range rep.Findings {
			got = append(got, f.RuleID)
			if s := fmt.Sprint(f.Evidence); strings.Contains(s, "c2lnbmF0dXJl") {
				t.Errorf("%s: the whole token is in the evidence: %s", tt.version, s)
			}
		}
		slices.Sort(got)
		if fmt.Sprint(got) != tt.want {
			t.Errorf("%s leaky %v: %v, want %s", tt.version, tt.leaky, got, tt.want)
		}
	}
}

// TestArtifactorySubject: a token for another user isn't the leak.
func TestArtifactorySubject(t *testing.T) {
	t.Parallel()
	other := "x." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"jfac@01abc/users/admin"}`)) + ".y"
	if artifactorySubject(other) != "jfac@01abc/users/admin" || artifactorySubject("not-a-jwt") != "" {
		t.Error("artifactorySubject")
	}
}
