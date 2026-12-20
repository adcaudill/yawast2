package apps

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// TestGitLabCILint: a GitLab that lints for anyone is reported firm, and
// certain when the remote include's host is looked up (--oob); one asking
// for a login isn't reported.
func TestGitLabCILint(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name      string
		open, oob bool
		want      finding.Confidence
	}{{"open", true, false, finding.ConfidenceFirm}, {"open, oob", true, true, finding.ConfidenceCertain}, {"fixed", false, true, 0}} {
		oobSrv := oobtest.New()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/users/sign_in":
				fmt.Fprint(w, "<html><title>Sign in · GitLab</title></html>")
			case "/api/v4/ci/lint":
				if !c.open {
					http.Error(w, `{"message":"401 Unauthorized"}`, http.StatusUnauthorized)
					return
				}
				var v struct{ Content string }
				_ = json.NewDecoder(r.Body).Decode(&v)
				if strings.Contains(v.Content, "remote: http://") {
					oobSrv.HitAll(v.Content, "dns", "192.0.2.80")
				}
				fmt.Fprint(w, `{"status":"valid","errors":[],"warnings":[]}`)
			default:
				http.NotFound(w, r)
			}
		}))
		settings := engine.Settings{}
		if c.oob {
			settings = engine.Settings{OOB: oobSrv.Session(t), OOBWait: 200 * time.Millisecond}
		}
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, settings, GitLabCILint{})
		srv.Close()
		oobSrv.Close()
		fs := enginetest.Find(rep, ruleGitLabCILint)
		if (len(fs) == 1) != (c.want != 0) {
			t.Errorf("%s: %v", c.name, rep.Findings)
			continue
		}
		if c.want != 0 && fs[0].Confidence != c.want {
			t.Errorf("%s: confidence %v", c.name, fs[0].Confidence)
		}
	}
}
