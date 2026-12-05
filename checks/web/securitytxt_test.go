package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func TestSecurityTxt(t *testing.T) {
	prev := securityTxtNow
	securityTxtNow = func() time.Time { return time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC) }
	defer func() { securityTxtNow = prev }()

	for _, tc := range []struct {
		name, body, ct string
		want           []string
	}{
		{"current", "Contact: mailto:security@example.com\nExpires: 2027-06-30T23:59:59Z\n", "text/plain", nil},
		{"expired", "Contact: mailto:security@example.com\nExpires: 2025-01-01T00:00:00Z\n", "text/plain; charset=utf-8", []string{ruleSecurityTxtExpired}},
		{"incomplete", "# no fields\nPolicy: https://example.com/policy\n", "text/plain", []string{ruleSecurityTxtInvalid}},
		{"html page", "<html>Contact: us</html>", "text/html", []string{ruleSecurityTxtMissing}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/.well-known/security.txt" {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", tc.ct)
				fmt.Fprint(w, tc.body)
			}))
			defer srv.Close()
			got := enginetest.RuleIDs(enginetest.Run(t, srv.URL+"/", engine.Passive, SecurityTxt{}))
			if (len(got) != 0 || len(tc.want) != 0) && fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Errorf("rules = %v, want %v", got, tc.want)
			}
		})
	}
}
