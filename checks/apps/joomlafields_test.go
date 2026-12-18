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

var joomlaOrder = regexp.MustCompile(`concat\(0x7e,\(select (\d+)\*(\d+)\)\)`)

// joomlaFieldsSite is Joomla 3.7; vulnerable evaluates the ordering.
func joomlaFieldsSite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("option") == "com_fields" {
			if m := joomlaOrder.FindStringSubmatch(r.URL.Query().Get("list[fullordering]")); vulnerable && m != nil {
				a, _ := strconv.Atoi(m[1])
				b, _ := strconv.Atoi(m[2])
				w.WriteHeader(http.StatusInternalServerError)
				fmt.Fprintf(w, "XPATH syntax error: &#039;~%d&#039;", a*b)
				return
			}
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		fmt.Fprint(w, `<html><meta name="generator" content="Joomla! - Open Source Content Management"></html>`)
	})
}

func TestJoomlaFields(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(joomlaFieldsSite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, JoomlaFields{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleJoomlaFields
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
