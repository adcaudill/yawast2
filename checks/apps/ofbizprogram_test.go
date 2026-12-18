package apps

import (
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

var ofbizThrow = regexp.MustCompile(`throw new Exception\("([^"]+)"\+\((\d+)\*(\d+)\)\);`)

// ofbizExportSite is OFBiz; vulnerable runs ProgramExport's Groovy
// through main.
func ofbizExportSite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "OFBiz.Visitor", Value: "1", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		if r.URL.Path == "/webtools/control/main/ProgramExport" && r.Method == http.MethodPost && vulnerable {
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			_ = r.ParseMultipartForm(1 << 20) //nolint:gosec // bounded by MaxBytesReader
			if m := ofbizThrow.FindStringSubmatch(r.FormValue("groovyProgram")); m != nil {
				a, _ := strconv.Atoi(m[2])
				b, _ := strconv.Atoi(m[3])
				fmt.Fprintf(w, "<html>java.lang.Exception: %s%d</html>", m[1], a*b)
				return
			}
		}
		fmt.Fprint(w, `<html>Powered by <a href="http://ofbiz.apache.org">Apache OFBiz.</a></html>`)
	})
}

func TestOFBizProgramExport(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(ofbizExportSite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, OFBizProgramExport{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleOFBizProgramExport
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
