package apps

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func TestManageEngineXMLRPC(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/xmlrpc" || r.Method != http.MethodPost {
				http.NotFound(w, r)
				return
			}
			b, _ := io.ReadAll(r.Body)
			if vulnerable && strings.Contains(string(b), "<ex:serializable>"+manageEngineJunk) {
				fmt.Fprint(w, `<methodResponse><fault><value><struct><member><name>faultString</name>`+
					`<value>Failed to read result object: invalid type code: 61</value></member></struct></value></fault></methodResponse>`)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, ManageEngineXMLRPC{})
		srv.Close()
		if got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleManageEngineXMLRPC; got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
