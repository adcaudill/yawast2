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

var drupalKey = regexp.MustCompile(`^name\[0 or updatexml\(0,concat\(0x7e,\(select (\d+)\*(\d+)\)\),0\)#\]$`)

// drupal7Site is Drupal 7; vulnerable puts name[]'s keys into SQL.
func drupal7Site(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			for k := range r.PostForm {
				if m := drupalKey.FindStringSubmatch(k); vulnerable && m != nil {
					a, _ := strconv.Atoi(m[1])
					b, _ := strconv.Atoi(m[2])
					fmt.Fprintf(w, "PDOException: SQLSTATE[HY000]: General error: 1105 XPATH syntax error: &#039;~%d&#039;", a*b)
					return
				}
			}
			fmt.Fprint(w, "Sorry, unrecognized username or password.")
			return
		}
		fmt.Fprint(w, `<html><meta name="Generator" content="Drupal 7 (http://drupal.org)" /></html>`)
	})
}

func TestDrupalgeddon(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(drupal7Site(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, Drupalgeddon{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleDrupalgeddon
		if got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
