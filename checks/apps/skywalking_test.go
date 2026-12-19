package apps

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestSkyWalkingSQLi: a SkyWalking whose metric id reaches the SQL (7.0.0;
// the database's error names the UNION row's value) is reported; one
// without (8.x) isn't.
func TestSkyWalkingSQLi(t *testing.T) {
	union := regexp.MustCompile(`CONCAT\('([a-z]+)',(\d+)\*(\d+)\)`)
	for _, vuln := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var q struct{ Query string }
			_ = json.NewDecoder(r.Body).Decode(&q)
			switch m := union.FindStringSubmatch(q.Query); {
			case q.Query == "{getTimeInfo{timezone}}":
				fmt.Fprint(w, `{"data":{"getTimeInfo":{"timezone":"+0000"}}}`)
			case m != nil && vuln:
				a, _ := strconv.Atoi(m[2])
				b, _ := strconv.Atoi(m[3])
				fmt.Fprintf(w, `{"errors":[{"message":"Data conversion error converting \"%s%d\""}]}`, m[1], a*b)
			default:
				fmt.Fprint(w, `{"errors":[{"message":"Validation error"}]}`)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, SkyWalkingSQLi{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleSkyWalkingSQLi)) == 1; got != vuln {
			t.Errorf("vulnerable %v: found %v", vuln, got)
		}
	}
}
