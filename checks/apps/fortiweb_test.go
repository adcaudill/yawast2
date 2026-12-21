package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func fortiWebSite(traversal bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch p := r.URL.EscapedPath(); {
		case p == "/":
			fmt.Fprint(w, "<html><title>FortiWeb - </title></html>")
		case p == fortiWebTraversal && traversal:
			fmt.Fprint(w, `{"errcode": "0", "message": "(null)"}`)
		case p == "/cgi-bin/fwbcgi" || p == fortiWebTraversal:
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, `{"errcode": "-20001", "message": "The REST API has invalid URL."}`)
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	})
}

func TestFortiWeb(t *testing.T) {
	t.Parallel()
	for _, traversal := range []bool{true, false} {
		srv := httptest.NewServer(fortiWebSite(traversal))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, FortiWeb{})
		srv.Close()
		if got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleFortiWebTraversal; got != traversal {
			t.Errorf("traversal %v: %v", traversal, rep.Findings)
		}
	}
}
