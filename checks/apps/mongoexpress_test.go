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

// mongoExpressSite is mongo-express; vulnerable evaluates checkValid's
// document with Function reachable (a pid of 42).
func mongoExpressSite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/checkValid" {
			fmt.Fprint(w, "<html><head><title>Home - Mongo Express</title></head></html>")
			return
		}
		_ = r.ParseForm()
		doc := r.PostForm.Get("document")
		if vulnerable && strings.Contains(doc, `constructor("return process")().pid>0?`) {
			fmt.Fprint(w, "Valid")
			return
		}
		fmt.Fprint(w, "Invalid")
	})
}

func TestMongoExpress(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(mongoExpressSite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, MongoExpress{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleMongoExpress
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
