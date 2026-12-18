package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var phpEcho = regexp.MustCompile(`^zerodiumecho "([^"]+)"\.\((\d+)\*(\d+)\);$`)

// phpBackdoorSite is PHP 8.1.0-dev; backdoored runs the header's echo.
func phpBackdoorSite(backdoored bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "PHP/8.1.0-dev")
		if m := phpEcho.FindStringSubmatch(r.Header.Get("User-Agentt")); backdoored && m != nil {
			a, _ := strconv.Atoi(m[2])
			b, _ := strconv.Atoi(m[3])
			fmt.Fprint(w, m[1], a*b)
		}
		fmt.Fprint(w, "hello")
	})
}

func TestPHPBackdoor(t *testing.T) {
	t.Parallel()
	for _, backdoored := range []bool{true, false} {
		srv := httptest.NewServer(phpBackdoorSite(backdoored))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, PHPBackdoor{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == rulePHPBackdoor
		if got != backdoored {
			t.Errorf("backdoored %v: %v", backdoored, rep.Findings)
		}
	}
}
