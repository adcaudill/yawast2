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

// dataEaseSite is DataEase under /dataease/; geo lets /geo/../ past the
// filter, jwt a token with a bad signature.
func dataEaseSite(geo, jwt bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.RequestURI == "/geo/../dataease/de2api/datasource/types" && geo:
			fmt.Fprint(w, `{"code":0,"msg":null,"data":["folder","API","mysql"]}`)
		case strings.HasSuffix(r.RequestURI, "/de2api/user/info") && r.Header.Get("X-DE-TOKEN") != "" && jwt:
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"code":400,"msg":"Request processing failed: java.lang.IllegalStateException: getWriter() has already been called for this response"}`)
		case strings.Contains(r.RequestURI, "/de2api/"):
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprintf(w, `{"code":401,"msg":"token is empty for uri {%s}"}`, r.URL.Path)
		default:
			fmt.Fprint(w, `<html><head><script src="./js/dataease.js"></script></head></html>`)
		}
	})
}

func TestDataEase(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ geo, jwt bool }{{true, true}, {false, true}, {false, false}} {
		srv := httptest.NewServer(dataEaseSite(tt.geo, tt.jwt))
		rep := enginetest.Run(t, srv.URL+"/dataease/", engine.Safe, recon.Root{}, DataEase{})
		srv.Close()
		got := map[string]bool{}
		for _, f := range rep.Findings {
			got[f.RuleID] = true
		}
		if got[ruleDataEaseGeo] != tt.geo || got[ruleDataEaseJWT] != tt.jwt || len(got) != len(rep.Findings) {
			t.Errorf("%+v: %v", tt, rep.Findings)
		}
	}
}
