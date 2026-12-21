package apps

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
)

var magentoTestSystem = regexp.MustCompile(`SYSTEM "http://([^"/]+)/`)

// TestMagento: an address whose XML names a DTD on the out-of-band host is
// fetched by a vulnerable store (certain); a fixed one doesn't; nothing is
// sent without --oob.
func TestMagento(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ vulnerable, oob, want bool }{{true, true, true}, {false, true, false}, {true, false, false}} {
		oobSrv := oobtest.New()
		posted := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/rest/V1/directory/currency":
				fmt.Fprint(w, `{"base_currency_code":"USD","base_currency_symbol":"$"}`)
			case strings.HasSuffix(r.URL.Path, "/estimate-shipping-methods") && r.Method == http.MethodPost:
				posted = true
				b, _ := io.ReadAll(r.Body)
				var body struct {
					Address struct {
						TotalsReader struct {
							CollectorList struct {
								TotalCollector struct {
									SourceData struct {
										Data string `json:"data"`
									} `json:"sourceData"`
								} `json:"totalCollector"`
							} `json:"collectorList"`
						} `json:"totalsReader"`
					} `json:"address"`
				}
				_ = json.Unmarshal(b, &body)
				if m := magentoTestSystem.FindStringSubmatch(body.Address.TotalsReader.CollectorList.TotalCollector.SourceData.Data); m != nil && tt.vulnerable {
					oobSrv.HitAll(m[1], "http", "192.0.2.70:40000")
				}
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `{"message":"No such entity with cartId"}`)
			default:
				http.NotFound(w, r)
			}
		}))
		settings := engine.Settings{}
		if tt.oob {
			settings = engine.Settings{OOB: oobSrv.Session(t), OOBWait: 200 * time.Millisecond}
		}
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, settings, Magento{})
		srv.Close()
		oobSrv.Close()
		if got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleMagentoCosmicSting; got != tt.want {
			t.Errorf("vulnerable %v oob %v: %v", tt.vulnerable, tt.oob, rep.Findings)
		}
		if !tt.oob && posted {
			t.Error("posted without --oob")
		}
	}
}
