package apps

import (
	"encoding/base64"
	"encoding/json"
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
// filter, jwt a token with a bad signature, h2 runs an H2 URL's INIT.
func dataEaseSite(geo, jwt, h2 bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/de2api/datasource/validate") && r.Header.Get("X-DE-TOKEN") != "" && jwt:
			var req struct {
				Configuration string `json:"configuration"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			conf, _ := base64.StdEncoding.DecodeString(req.Configuration)
			var c struct {
				JDBC string `json:"jdbc"`
			}
			_ = json.Unmarshal(conf, &c)
			w.WriteHeader(http.StatusBadRequest)
			if i := strings.Index(c.JDBC, "SELECT * FROM "); h2 && i >= 0 {
				table := c.JDBC[i+len("SELECT * FROM "):]
				fmt.Fprintf(w, `{"code":400,"msg":"DEException(code=40001, msg=Table \"%s\" not found (this database is empty))"}`, table)
				return
			}
			fmt.Fprintf(w, `{"code":400,"msg":"DEException(code=40001, msg=Has illegal parameter: %s)"}`, c.JDBC)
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
	for _, tt := range []struct{ geo, jwt, h2 bool }{{true, true, true}, {false, true, true}, {false, true, false}, {false, false, false}} {
		srv := httptest.NewServer(dataEaseSite(tt.geo, tt.jwt, tt.h2))
		rep := enginetest.Run(t, srv.URL+"/dataease/", engine.Safe, recon.Root{}, DataEase{})
		srv.Close()
		got := map[string]bool{}
		for _, f := range rep.Findings {
			got[f.RuleID] = true
		}
		if got[ruleDataEaseGeo] != tt.geo || got[ruleDataEaseJWT] != tt.jwt || got[ruleDataEaseH2] != tt.h2 || len(got) != len(rep.Findings) {
			t.Errorf("%+v: %v", tt, rep.Findings)
		}
	}
}
