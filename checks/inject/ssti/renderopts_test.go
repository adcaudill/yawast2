package ssti_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/ssti"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// optionProduct is the product an EJS render option's code prints.
var optionProduct = regexp.MustCompile(`^x;__append\(String\((\d+)\*(\d+)\)\);x$`)

// TestRenderOptions: an Express page rendering with the query as its data
// and options (EJS before 3.1.7) is reported on its outputFunctionName;
// one that refuses the option isn't.
func TestRenderOptions(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/":
				fmt.Fprint(w, `<html><a href="/greet?name=visitor">Greeting</a></html>`)
			case "/greet":
				out := ""
				if m := optionProduct.FindStringSubmatch(r.URL.Query().Get("settings[view options][outputFunctionName]")); m != nil {
					if !vulnerable {
						http.Error(w, "outputFunctionName is not a valid JS identifier.", http.StatusInternalServerError)
						return
					}
					a, _ := strconv.Atoi(m[1])
					b, _ := strconv.Atoi(m[2])
					out = strconv.Itoa(a * b)
				}
				fmt.Fprintf(w, "%s<html><h1>Hello, %s</h1></html>", out, r.URL.Query().Get("name"))
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 3}, ssti.Check{})
		srv.Close()
		got := false
		for _, f := range enginetest.Find(rep, "inject.ssti") {
			got = got || f.Location.Parameter == "settings[view options][outputFunctionName]"
		}
		if got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
