package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestWordPressTemplate: a WordPress whose page answers with OPML for a
// pagename climbing out of page-templates is reported; one that keeps the
// page isn't.
func TestWordPressTemplate(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			switch {
			case q.Get("rest_route") == "/wp/v2/pages":
				fmt.Fprint(w, `[{"id":4}]`)
			case q.Get("page_id") == "4" && strings.HasPrefix(q.Get("pagename"), "templates%2f%2e%2e") && vulnerable:
				w.Header().Set("Content-Type", "text/xml; charset=UTF-8")
				fmt.Fprint(w, `<?xml version="1.0"?><opml version="1.0"><head><title>Links</title></head><body></body></opml>`)
			default:
				fmt.Fprint(w, `<html><head><link rel="stylesheet" href="/wp-content/themes/twentytwelve/style.css"><title>About</title></head></html>`)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, WordPressTemplate{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleWPTemplate)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, rep.Findings)
		}
	}
}
