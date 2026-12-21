package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestNextChat: /api/cors/ answering NextChat's own configuration (fetched
// at localhost:3000) is reported; one answering the application's page
// isn't.
func TestNextChat(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/api/config":
				fmt.Fprint(w, `{"needCode":false,"hideUserApiKey":false}`)
			case vulnerable && r.URL.Path == "/api/cors/http/localhost:3000/api/config":
				fmt.Fprint(w, `{"needCode":false,"hideUserApiKey":false}`)
			case strings.HasPrefix(r.URL.Path, "/api/cors/") || r.URL.Path == "/":
				fmt.Fprint(w, "<html><head><title>NextChat</title></head></html>")
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, NextChat{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleNextChatCORS)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
