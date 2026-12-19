package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestSonarQube: settings listed without credentials are reported (with
// the credential settings named); a 401 isn't.
func TestSonarQube(t *testing.T) {
	t.Parallel()
	for _, open := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/system/status":
				fmt.Fprint(w, `{"id":"x","version":"8.4.2.36762","status":"UP"}`)
			case "/api/settings/values":
				if !open {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				fmt.Fprint(w, `{"settings":[{"key":"sonar.core.serverBaseURL","value":"x"},{"key":"email.smtp_password","value":"x"}]}`)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, SonarQube{})
		srv.Close()
		fs := enginetest.Find(rep, ruleSonarSettings)
		if got := len(fs) == 1 && fs[0].Evidence.Data["credential_settings"] == "email.smtp_password"; got != open {
			t.Errorf("open %v: %v", open, fs)
		}
	}
}
