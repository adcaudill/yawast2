package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// joomlaSite is Joomla 4; vulnerable lists its configuration for
// public=true.
func joomlaSite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/index.php/v1/config/application" {
			if vulnerable && r.URL.Query().Get("public") == "true" {
				fmt.Fprint(w, `{"data":[{"attributes":{"sitename":"Lab","id":1}},{"attributes":{"user":"root","id":2}},{"attributes":{"password":"s3cret-db","id":3}}]}`)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"errors":[{"title":"Forbidden"}]}`)
			return
		}
		fmt.Fprint(w, `<html><meta name="generator" content="Joomla! - Open Source Content Management"></html>`)
	})
}

func TestJoomlaAPI(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(joomlaSite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, JoomlaAPI{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleJoomlaConfig
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
		if got && strings.Contains(fmt.Sprintf("%+v", rep.Findings[0].Evidence), "s3cret-db") {
			t.Errorf("the database password was kept in the evidence")
		}
	}
}
