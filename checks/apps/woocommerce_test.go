package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var wooSleepIn = regexp.MustCompile(`SLEEP\((\d+)\)`)

// TestWooCommerce: a Store API that decodes the taxonomy twice more and
// sleeps as it asks is reported; one that doesn't sleep isn't.
func TestWooCommerce(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/":
				fmt.Fprint(w, `<html><link rel="stylesheet" href="/wp-content/themes/x/style.css"></html>`)
			case "/wp-json/wc/store":
				fmt.Fprint(w, `{"namespace":"wc\/store","routes":{"\/wc\/store\/products\/collection-data":{}}}`)
			case "/wp-json/wc/store/products/collection-data":
				tax := r.URL.Query().Get("calculate_attribute_counts[0][taxonomy]")
				for range 2 { // WooCommerce decodes it twice more
					tax, _ = url.PathUnescape(tax)
				}
				if m := wooSleepIn.FindStringSubmatch(tax); m != nil && vulnerable {
					n, _ := strconv.Atoi(m[1])
					time.Sleep(time.Duration(n) * time.Second)
				}
				fmt.Fprint(w, `{"price_range":null,"attribute_counts":[]}`)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{TimeDelay: time.Second},
			recon.Root{}, discovery.Crawl{MaxPages: 2}, WooCommerce{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleWooCommerceSQLi)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
