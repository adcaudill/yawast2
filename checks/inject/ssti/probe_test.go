package ssti_test

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/inject/ssti"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
)

// TestSkipsStrippedSyntaxes: where the input loses its braces, no brace
// syntax is sent (the probe, which has braces, is the only one); where the
// page only encodes them for HTML, they're all sent (the template runs
// before the page is encoded).
func TestSkipsStrippedSyntaxes(t *testing.T) {
	for _, tt := range []struct {
		name   string
		filter func(string) string
		braces int // requests with { besides the probe
	}{
		{"stripped", strings.NewReplacer("{", "", "}", "").Replace, 0},
		{"encoded", html.EscapeString, -1},
	} {
		var mu sync.Mutex
		braces := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query().Get("q")
			if strings.Contains(q, "{") && !strings.Contains(q, "{yx") { // not the probe ({ then its marker)
				mu.Lock()
				braces++
				mu.Unlock()
			}
			fmt.Fprint(w, "<p>"+tt.filter(q)+"</p>")
		}))
		pts := []inject.Point{{Method: "GET", URL: mustURL(t, srv.URL+"/?q=x"), Name: "q", Value: "x", Location: inject.LocQuery}}
		enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, enginetest.Seed{Points: pts}, ssti.Check{})
		srv.Close()
		mu.Lock()
		got := braces
		mu.Unlock()
		if tt.braces == 0 && got != 0 {
			t.Errorf("%s: %d brace payloads sent", tt.name, got)
		}
		if tt.braces < 0 && got == 0 {
			t.Errorf("%s: no brace payloads sent", tt.name)
		}
	}
}
