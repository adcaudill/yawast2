package apps

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var jimuString = regexp.MustCompile(`ObjectConstructor"\?new\(\)>\$\{oc\("java\.lang\.String","([^"]+)"\+\((\d+)\*(\d+)\)\?c\)\}`)

// jimuSite is JimuReport; vulnerable lets ?new() build the String.
func jimuSite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/jmreport/list":
			fmt.Fprint(w, `<html><script src="/jmreport/desreport_/js/x.js"></script></html>`)
		case "/jmreport/queryFieldBySql":
			var q struct{ SQL string }
			_ = json.NewDecoder(r.Body).Decode(&q)
			if m := jimuString.FindStringSubmatch(q.SQL); vulnerable && m != nil {
				a, _ := strconv.Atoi(m[2])
				b, _ := strconv.Atoi(m[3])
				fmt.Fprintf(w, `{"success":true,"result":{"fieldList":[{"fieldName":"%s%d"}]}}`, m[1], a*b)
				return
			}
			fmt.Fprint(w, `{"success":false,"message":"Instantiating freemarker.template.utility.ObjectConstructor is not allowed"}`)
		default:
			http.NotFound(w, r)
		}
	})
}

func TestJimuReport(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(jimuSite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, JimuReport{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleJimuReport
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
