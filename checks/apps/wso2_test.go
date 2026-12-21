package apps

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestWSO2: an upload whose field name climbs into authenticationendpoint,
// served back, is reported; a server that requires authorization for the
// upload isn't. The marker stays, so the check is intrusive.
func TestWSO2(t *testing.T) {
	t.Parallel()
	if (WSO2{}).Meta().Intrusiveness != engine.Intrusive {
		t.Error("apps.wso2 leaves a file: it must be intrusive")
	}
	for _, tt := range []struct {
		vulnerable bool
		level      engine.Intrusiveness
		want       bool
	}{
		{true, engine.Intrusive, true},
		{false, engine.Intrusive, false},
	} {
		var mu sync.Mutex
		files := map[string]string{}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/carbon/":
				w.Header().Set("Location", "/carbon/admin/index.jsp")
				w.WriteHeader(http.StatusFound)
			case r.URL.Path == "/fileupload/toolsAny" && r.Method == http.MethodPost:
				if !tt.vulnerable {
					http.Error(w, `{"code":401}`, http.StatusUnauthorized)
					return
				}
				mr, err := r.MultipartReader()
				if err != nil {
					http.Error(w, "", http.StatusBadRequest)
					return
				}
				for {
					part, err := mr.NextPart()
					if err != nil {
						break
					}
					const prefix = "../../../../repository/deployment/server/webapps/"
					if name := part.FormName(); strings.HasPrefix(name, prefix) {
						b, _ := io.ReadAll(part)
						mu.Lock()
						files["/"+strings.TrimPrefix(name, prefix)] = string(b)
						mu.Unlock()
					}
				}
				fmt.Fprint(w, "1.7977E12")
			default:
				mu.Lock()
				body, ok := files[r.URL.Path]
				mu.Unlock()
				if ok {
					fmt.Fprint(w, body)
					return
				}
				fmt.Fprint(w, "<html><title>WSO2 Management Console</title></html>")
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", tt.level, WSO2{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleWSO2Upload)) == 1; got != tt.want {
			t.Errorf("vulnerable %v at %v: reported %v", tt.vulnerable, tt.level, got)
		}
	}
}
