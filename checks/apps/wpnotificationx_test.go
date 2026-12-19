package apps

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// notificationXSleepIn is the delay a NotificationX type asks for.
var notificationXSleepIn = regexp.MustCompile(`SLEEP\((\d+)\)`)

// TestWordPressNotificationX: an analytics route that sleeps as the type
// asks, once today's row exists (after a plain click), is reported; one
// that doesn't sleep isn't.
func TestWordPressNotificationX(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		var mu sync.Mutex
		row := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/":
				fmt.Fprint(w, `<html><link rel="stylesheet" href="/wp-content/themes/x/style.css"></html>`)
			case "/wp-json/notificationx/v1":
				fmt.Fprint(w, `{"namespace":"notificationx\/v1","routes":{"\/notificationx\/v1\/analytics":{}}}`)
			case "/wp-json/notificationx/v1/analytics":
				var body map[string]string
				_ = json.NewDecoder(r.Body).Decode(&body)
				mu.Lock()
				had := row
				row = true
				mu.Unlock()
				if m := notificationXSleepIn.FindStringSubmatch(body["type"]); m != nil && vulnerable && had {
					n, _ := strconv.Atoi(m[1])
					time.Sleep(time.Duration(n) * time.Second)
				}
				fmt.Fprint(w, `{"success":true}`)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{TimeDelay: time.Second},
			recon.Root{}, discovery.Crawl{MaxPages: 2}, WordPressNotificationX{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleNotificationX)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
