package apps

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestLobeChat: a proxy that fetches localhost is CVE-2024-32964; one
// that refuses localhost but fetches 0.0.0.0 is CVE-2024-47066; one that
// fetches neither is fixed.
func TestLobeChat(t *testing.T) {
	t.Parallel()
	const robots = "User-Agent: *\nAllow: /\n"
	for _, tt := range []struct {
		name string
		want string
	}{
		{"0.150.5", ruleLobeProxy},
		{"0.150.6", ruleLobeZeroHost},
		{"1.19.13", ""},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/robots.txt":
				fmt.Fprint(w, robots)
			case "/api/proxy":
				b, _ := io.ReadAll(r.Body)
				target := string(b)
				switch {
				case tt.want == ruleLobeProxy:
					fmt.Fprint(w, robots)
				case tt.want == ruleLobeZeroHost && strings.Contains(target, "0.0.0.0"):
					fmt.Fprint(w, robots)
				case tt.want == ruleLobeZeroHost:
					http.Error(w, `{"error":"Not support internal host proxy"}`, http.StatusBadRequest)
				default:
					fmt.Fprint(w, "<html><title>LobeChat</title></html>")
				}
			default:
				fmt.Fprint(w, "<html><head><title>LobeChat</title></head></html>")
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, LobeChat{})
		srv.Close()
		var got string
		for _, f := range rep.Findings {
			got += f.RuleID
		}
		if got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}
