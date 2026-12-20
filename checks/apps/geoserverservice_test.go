package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestGeoServerService: a GeoServer that refuses DropStoredQuery as WFS
// and answers it as x/WFS is reported; one refusing both isn't; one that
// answers the plain request (no rule) isn't.
func TestGeoServerService(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name              string
		ruled, prefixPass bool
		want              bool
	}{{"vulnerable", true, true, true}, {"fixed", true, false, false}, {"no rule", false, true, false}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/geoserver/ows" {
				http.NotFound(w, r)
				return
			}
			q := r.URL.Query()
			refused := c.ruled && (q.Get("service") == "WFS" || !c.prefixPass)
			if refused {
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}
			fmt.Fprintf(w, `<ows:ExceptionReport><ows:Exception exceptionCode="InvalidParameterValue"><ows:ExceptionText>Stored query %s does not exist.</ows:ExceptionText></ows:Exception></ows:ExceptionReport>`,
				q.Get("STOREDQUERY_ID"))
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, GeoServerService{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleGeoServerService)) == 1; got != c.want {
			t.Errorf("%s: reported %v", c.name, got)
		}
	}
}
