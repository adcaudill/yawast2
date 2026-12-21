package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func TestSmarterMail(t *testing.T) {
	t.Parallel()
	all := "[app.smartermail.cve-2025-52691 app.smartermail.cve-2026-23760 app.smartermail.cve-2026-24423]"
	for body, want := range map[string]string{
		`{"version":"100.0.9406","edition":2}`: all,
		`{"version":"100.0.9413","edition":2}`: "[app.smartermail.cve-2026-23760 app.smartermail.cve-2026-24423]",
		`{"version":"100.0.9511","edition":2}`: "[]",
		`{"version":"100.0.9406"}`:             "[]", // no edition: not SmarterMail's answer
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/licensing/about" {
				fmt.Fprint(w, body)
				return
			}
			http.NotFound(w, r)
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, SmarterMail{})
		srv.Close()
		var got []string
		for _, f := range rep.Findings {
			got = append(got, f.RuleID)
		}
		slices.Sort(got)
		if fmt.Sprint(got) != want {
			t.Errorf("%s: %v, want %s", body, got, want)
		}
	}
}
