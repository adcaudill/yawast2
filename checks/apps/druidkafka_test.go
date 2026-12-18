package apps

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
)

var druidLDAP = regexp.MustCompile(`ldap://([^/"]+)/`)

// druidKafkaSite is Druid at version; a version before 26 looks up the
// sampler's JndiLoginModule URL.
func druidKafkaSite(version string, lookup func(string)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/unified-console.html", http.StatusTemporaryRedirect)
		case "/status":
			fmt.Fprintf(w, `{"version":%q}`, version)
		case "/druid/indexer/v1/sampler":
			var spec struct {
				Spec struct {
					IOConfig struct {
						ConsumerProperties map[string]string `json:"consumerProperties"`
					} `json:"ioConfig"`
				} `json:"spec"`
			}
			_ = json.NewDecoder(r.Body).Decode(&spec)
			if m := druidLDAP.FindStringSubmatch(spec.Spec.IOConfig.ConsumerProperties["sasl.jaas.config"]); m != nil && version < "26" {
				lookup(m[1])
			}
			fmt.Fprint(w, `{"error":"Unable to create RecordSupplier"}`)
		default:
			fmt.Fprint(w, "<html><title>Apache Druid</title></html>")
		}
	})
}

func TestDruidKafkaJNDI(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		version   string
		oob, want bool
	}{
		{"25.0.0", true, true}, {"26.0.0", true, false}, {"25.0.0", false, false},
	} {
		oobSrv := oobtest.New()
		srv := httptest.NewServer(druidKafkaSite(tt.version, func(h string) { oobSrv.HitAll(h, "dns", "192.0.2.60") }))
		settings := engine.Settings{}
		if tt.oob {
			settings = engine.Settings{OOB: oobSrv.Session(t), OOBWait: 300 * time.Millisecond}
		}
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, settings, recon.Root{}, DruidKafkaJNDI{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleDruidKafkaJNDI
		if got != tt.want {
			t.Errorf("%+v: %v", tt, rep.Findings)
		}
	}
}
