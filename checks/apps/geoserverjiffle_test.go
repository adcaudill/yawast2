package apps

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var geoServerJiffleTest = regexp.MustCompile(`RuntimeException\("(yawast\d+-)" \+ \((\d+) \* (\d+)\)\)`)

// TestGeoServerJiffle: a GeoServer whose ras:Jiffle compiles the script's
// class (the exception holds the product) is reported; one that renders
// the script as Jiffle isn't, and one without the process isn't asked.
func TestGeoServerJiffle(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name              string
		process, compiles bool
		want              bool
	}{{"vulnerable", true, true, true}, {"fixed", true, false, false}, {"no wps", false, false, false}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/geoserver/ows" && c.process:
				fmt.Fprint(w, `<wps:ProcessDescriptions><ProcessDescription><ows:Identifier>ras:Jiffle</ows:Identifier></ProcessDescription></wps:ProcessDescriptions>`)
			case r.URL.Path == "/geoserver/wms" && r.Method == http.MethodPost:
				if !c.process {
					t.Errorf("%s: posted without the process", c.name)
				}
				b, _ := io.ReadAll(r.Body)
				if m := geoServerJiffleTest.FindStringSubmatch(string(b)); m != nil && c.compiles && strings.Contains(string(b), "ras:Jiffle") {
					x, _ := strconv.Atoi(m[2])
					y, _ := strconv.Atoi(m[3])
					fmt.Fprintf(w, `<ows:ExceptionReport><ows:ExceptionText>Process failed during execution
java.lang.RuntimeException: %s%d</ows:ExceptionText></ows:ExceptionReport>`, m[1], x*y)
					return
				}
				w.Header().Set("Content-Type", "image/tiff")
				fmt.Fprint(w, "II*\x00")
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, GeoServerJiffle{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleGeoServerJiffle)) == 1; got != c.want {
			t.Errorf("%s: reported %v", c.name, got)
		}
	}
}
