package apps

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// influxSite is InfluxDB at version with authentication on; vulnerable
// takes a JWT signed with an empty secret.
func influxSite(version string, vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Influxdb-Version", version)
		switch r.URL.Path {
		case "/ping":
			w.WriteHeader(http.StatusNoContent)
		case "/query":
			tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			parts := strings.Split(tok, ".")
			if vulnerable && len(parts) == 3 {
				mac := hmac.New(sha256.New, nil)
				mac.Write([]byte(parts[0] + "." + parts[1]))
				if base64.RawURLEncoding.EncodeToString(mac.Sum(nil)) == parts[2] {
					fmt.Fprint(w, `{"results":[{"statement_id":0,"series":[{"name":"databases","columns":["name"],"values":[["sample"]]}]}]}`)
					return
				}
			}
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"unable to parse authentication credentials"}`)
		default:
			http.NotFound(w, r)
		}
	})
}

func TestInfluxDB(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		version    string
		vulnerable bool
		want       bool
	}{{"1.6.6", true, true}, {"1.6.6", false, false}, {"1.7.6", true, false}} {
		srv := httptest.NewServer(influxSite(tt.version, tt.vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, InfluxDB{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleInfluxJWT
		if got != tt.want {
			t.Errorf("%+v: %v", tt, rep.Findings)
		}
	}
}
