package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestWordPressFastestCache: a site whose WP Fastest Cache (1.2.1) puts the
// sign-in cookie's user name in SQL sleeps as the cookie says, and is
// reported; 1.2.2, and 1.2.1 escaping the name, aren't.
func TestWordPressFastestCache(t *testing.T) {
	old := wpfcSleeps
	wpfcSleeps = []int{1, 2}
	t.Cleanup(func() { wpfcSleeps = old })
	sleep := regexp.MustCompile(`wordpress_logged_in_\w+=yw" OR \(SELECT\(1\)FROM\(SELECT\(SLEEP\((\d+)\)\)\)a\) OR "`)
	for _, tt := range []struct {
		version          string
		vulnerable, want bool
	}{{"1.2.1", true, true}, {"1.2.1", false, false}, {"1.2.2", true, false}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/wp-content/plugins/wp-fastest-cache/readme.txt" {
				fmt.Fprintf(w, "=== WP Fastest Cache ===\nStable tag: %s\n", tt.version)
				return
			}
			if m := sleep.FindStringSubmatch(r.Header.Get("Cookie")); m != nil && tt.vulnerable {
				n, _ := strconv.Atoi(m[1])
				time.Sleep(time.Duration(n) * time.Second)
			}
			fmt.Fprint(w, `<html><head><link rel="stylesheet" href="/wp-content/themes/t/style.css"></head></html>`)
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, WordPressFastestCache{})
		srv.Close()
		found := enginetest.Find(rep, ruleWPFastestCache)
		if (len(found) == 1) != tt.want || (tt.want && !strings.Contains(found[0].Evidence.Data["timings"], "SLEEP(2)")) {
			t.Errorf("%+v: %v", tt, found)
		}
	}
}
